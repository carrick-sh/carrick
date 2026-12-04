use crate::entry::{InitialWords, fatal_boot};
use crate::personality::Personality;
use carrick_core_abi::{
    X86_CPL0_INITIAL_EXTENT_GPA, X86_CPL0_INITIAL_EXTENT_MAX_SIZE, X86_CPL0_INITIAL_EXTENT_VA,
};
use carrick_core_abi::{
    X86_INITIAL_BOOT_LOADED, X86_INITIAL_BOOT_MAGIC, X86_INITIAL_BOOT_PORT,
    X86_INITIAL_BOOT_REFUSED, X86_INITIAL_BOOT_VERSION, X86_INITIAL_MAX_REGIONS,
    X86_INITIAL_MAX_STRINGS, X86_INITIAL_RUNNER_READY_PORT, X86InitialBootGrant,
    X86InitialBootRegion, X86InitialBootRequest, X86InitialBootString,
};
use carrick_el1::isa::x86::initial_mm::{
    InitialDataGrant, InitialFrameSource, InitialImageRegion, InitialImageSpec, InitialMmError,
    InitialSourceRange, InitialStackSpec, install_initial_image,
};
use carrick_guest_arch::{
    EditBacking, EditPermissions, FrameGpa, GuestLen, MmuBackend, RootGpa, UserVa,
};
use core::num::NonZeroU64;
use rust_alloc::vec::Vec;

const EXTENT_BASE: u64 = X86_CPL0_INITIAL_EXTENT_GPA;
const PAGE: u64 = 4096;

const fn extent_va(gpa: u64) -> u64 {
    X86_CPL0_INITIAL_EXTENT_VA + (gpa - EXTENT_BASE)
}

fn span(gpa: u64, bytes: u64, end: u64) -> bool {
    gpa >= EXTENT_BASE && gpa.checked_add(bytes).is_some_and(|last| last <= end)
}

fn area(gpa: u64, bytes: u64, end: u64) -> Option<(u64, u64)> {
    if !span(gpa, bytes, end) {
        return None;
    }
    Some((gpa, gpa.checked_add(bytes)?))
}

fn disjoint(mut areas: Vec<(u64, u64)>) -> bool {
    areas.retain(|(start, end)| start != end);
    areas.sort_unstable_by_key(|(start, _)| *start);
    areas.windows(2).all(|pair| pair[0].1 <= pair[1].0)
}

fn records<T>(gpa: u64, count: usize, end: u64) -> Option<&'static [T]> {
    let bytes = count.checked_mul(core::mem::size_of::<T>())? as u64;
    if !gpa.is_multiple_of(core::mem::align_of::<T>() as u64) || !span(gpa, bytes, end) {
        return None;
    }
    // SAFETY: the sole stopped carrier staged these retained records in the
    // supervisor direct window before this entry was installed on CPU 0.
    Some(unsafe { core::slice::from_raw_parts(extent_va(gpa) as *const T, count) })
}

struct GrantedFrames<'a> {
    grants: &'a [X86InitialBootGrant],
    table_count: usize,
    tables_taken: usize,
    data_taken: usize,
    /// The data grant the editor took last: the only frame it may fill.
    current: Option<FrameGpa>,
    /// The host's retained, writable publication array (its first record
    /// and capacity), filled in grant order.
    publications: *mut carrick_el1_abi::GuestMmuPublication,
    publication_capacity: usize,
    published: usize,
    staged_end: u64,
    extent_end: u64,
}

impl GrantedFrames<'_> {
    fn valid(&self, grant: &X86InitialBootGrant) -> bool {
        grant.gpa.is_multiple_of(PAGE)
            && span(grant.gpa, PAGE, self.extent_end)
            && grant.frame_id != 0
            && grant.mapping_id != 0
            && grant.owner_generation != 0
            && grant.inventory_revision != 0
    }
}

impl InitialFrameSource for GrantedFrames<'_> {
    fn take_zeroed_table(&mut self) -> Option<RootGpa> {
        let grant = self.grants.get(self.tables_taken)?;
        if self.tables_taken >= self.table_count || !self.valid(grant) {
            return None;
        }
        self.tables_taken += 1;
        RootGpa::page_aligned(FrameGpa::new(grant.gpa))
    }

    fn take_zeroed_data(&mut self) -> Option<InitialDataGrant> {
        self.current = None;
        let grant = self.grants.get(self.table_count + self.data_taken)?;
        if !self.valid(grant) {
            return None;
        }
        self.data_taken += 1;
        self.current = Some(FrameGpa::new(grant.gpa));
        Some(InitialDataGrant {
            frame: FrameGpa::new(grant.gpa),
            backing: EditBacking {
                frame_id: NonZeroU64::new(grant.frame_id)?,
                mapping_id: NonZeroU64::new(grant.mapping_id)?,
                owner_generation: NonZeroU64::new(grant.owner_generation)?,
                inventory_revision: NonZeroU64::new(grant.inventory_revision)?,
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
        let start = source.raw();
        if self.current != Some(grant.frame)
            || !span(start, u64::from(len), self.staged_end)
            || u64::from(offset) + u64::from(len) > PAGE
        {
            return false;
        }
        // SAFETY: the source is a staged immutable byte span, and this grant
        // is a distinct retained private frame still hidden from EL0.
        unsafe {
            core::ptr::copy_nonoverlapping(
                extent_va(start) as *const u8,
                (extent_va(grant.frame.raw()) + u64::from(offset)) as *mut u8,
                usize::from(len),
            );
        }
        true
    }

    fn record_publication(&mut self, publication: carrick_el1_abi::GuestMmuPublication) -> bool {
        if self.published >= self.publication_capacity {
            return false;
        }
        // SAFETY: the stopped host reserved this writable publication array
        // of `publication_capacity` records in the retained extent, which no
        // Rust reference names; this owner writes each slot once, in grant
        // order, before the host reads any of them back.
        unsafe {
            self.publications.add(self.published).write(publication);
        }
        self.published += 1;
        true
    }

    fn write_data(&mut self, grant: InitialDataGrant, offset: u16, bytes: &[u8]) -> bool {
        if self.current != Some(grant.frame)
            || u64::from(offset)
                .checked_add(bytes.len() as u64)
                .is_none_or(|end| end > PAGE)
        {
            return false;
        }
        // SAFETY: this exact unpublished frame grant is retained, writable
        // and disjoint from the staged byte source.
        unsafe {
            core::ptr::copy_nonoverlapping(
                bytes.as_ptr(),
                (extent_va(grant.frame.raw()) + u64::from(offset)) as *mut u8,
                bytes.len(),
            );
        }
        true
    }
}

fn load(request: &mut X86InitialBootRequest) -> Option<(u64, u64)> {
    if request.magic != X86_INITIAL_BOOT_MAGIC
        || request.version != X86_INITIAL_BOOT_VERSION
        || request.image_features & !carrick_core_abi::X86_INITIAL_HAS_VDSO != 0
        || request.layout_hash != carrick_el1_abi::EL1_ABI_LAYOUT_HASH
        || request.region_count == 0
        || request.executable_region_count == 0
        || request.executable_region_count > request.region_count
        || request.region_count as usize > X86_INITIAL_MAX_REGIONS
        || usize::from(request.argc) + usize::from(request.envc) > X86_INITIAL_MAX_STRINGS
        || request.extent_pages == 0
    {
        return None;
    }
    let extent_bytes = u64::from(request.extent_pages).checked_mul(PAGE)?;
    if extent_bytes > X86_CPL0_INITIAL_EXTENT_MAX_SIZE {
        return None;
    }
    let end = EXTENT_BASE.checked_add(extent_bytes)?;
    if !span(
        EXTENT_BASE,
        core::mem::size_of::<X86InitialBootRequest>() as u64,
        end,
    ) {
        return None;
    }
    let string_count = usize::from(request.argc) + usize::from(request.envc);
    let grant_count =
        (request.table_grant_count as usize).checked_add(request.data_grant_count as usize)?;
    let mut areas = Vec::with_capacity(5 + request.region_count as usize + string_count);
    areas.push(area(
        EXTENT_BASE,
        core::mem::size_of::<X86InitialBootRequest>() as u64,
        end,
    )?);
    areas.push(area(
        request.regions_gpa,
        (request.region_count as usize).checked_mul(core::mem::size_of::<X86InitialBootRegion>())?
            as u64,
        end,
    )?);
    areas.push(area(
        request.strings_gpa,
        string_count.checked_mul(core::mem::size_of::<X86InitialBootString>())? as u64,
        end,
    )?);
    areas.push(area(
        request.grants_gpa,
        grant_count.checked_mul(core::mem::size_of::<X86InitialBootGrant>())? as u64,
        end,
    )?);
    areas.push(area(
        request.publications_gpa,
        (request.publication_capacity as usize)
            .checked_mul(core::mem::size_of::<carrick_el1_abi::GuestMmuPublication>())?
            as u64,
        end,
    )?);
    if !disjoint(areas.clone()) {
        return None;
    }
    let regions =
        records::<X86InitialBootRegion>(request.regions_gpa, request.region_count as usize, end)?;
    let strings = records::<X86InitialBootString>(request.strings_gpa, string_count, end)?;
    let grants = records::<X86InitialBootGrant>(request.grants_gpa, grant_count, end)?;
    let publications = records::<carrick_el1_abi::GuestMmuPublication>(
        request.publications_gpa,
        request.publication_capacity as usize,
        end,
    )?;
    let first_grant = grants.first()?.gpa;
    if request.table_grant_count == 0
        || request.data_grant_count == 0
        || request.publication_capacity < request.data_grant_count
    {
        return None;
    }
    // Boot admits its tables as one global span (`admit_tables`), so its
    // grant is a single run. An exec successor's grant may span several.
    // The run is checked in place, with no record per page (#3204).
    if !grants.iter().zip(0u64..).all(|(grant, page)| {
        page.checked_mul(PAGE)
            .and_then(|offset| first_grant.checked_add(offset))
            == Some(grant.gpa)
    }) || first_grant == 0
        || !first_grant.is_multiple_of(PAGE)
        || first_grant < request.publications_gpa
    {
        return None;
    }
    let occupied_end = first_grant.checked_add(grant_count.checked_mul(PAGE as usize)? as u64)?;
    let working = carrick_core_abi::X86PrepareTableSpan::derive(
        GuestLen::new(extent_bytes),
        FrameGpa::new(occupied_end),
        core::num::NonZeroUsize::new(2)?,
    )?;
    let reserve = carrick_core_abi::X86TableReserve::derive(FrameGpa::new(occupied_end), working)?;
    let staged_end = first_grant;
    areas.push(area(
        first_grant,
        grant_count.checked_mul(PAGE as usize)? as u64,
        end,
    )?);
    for region in regions {
        areas.push(area(region.source_gpa, region.initialized_len, staged_end)?);
    }
    for string in strings {
        areas.push(area(string.source_gpa, string.len, staged_end)?);
    }
    if !disjoint(areas) {
        return None;
    }
    let mut image_regions = Vec::with_capacity(regions.len());
    for region in regions {
        if !span(region.source_gpa, region.initialized_len, staged_end)
            || region.permissions & !7 != 0
        {
            return None;
        }
        image_regions.push(InitialImageRegion {
            start: UserVa::new(region.start),
            len: GuestLen::new(region.len),
            initialized_offset: GuestLen::new(region.initialized_offset),
            initialized: InitialSourceRange {
                start: FrameGpa::new(region.source_gpa),
                len: GuestLen::new(region.initialized_len),
            },
            perms: EditPermissions {
                readable: region.permissions & 1 != 0,
                writable: region.permissions & 2 != 0,
                executable: region.permissions & 4 != 0,
                user: true,
            },
        });
    }
    let mut argv = Vec::with_capacity(request.argc as usize);
    let mut envp = Vec::with_capacity(request.envc as usize);
    for (index, string) in strings.iter().enumerate() {
        if string.len > 0x1_0000 || !span(string.source_gpa, string.len, staged_end) {
            return None;
        }
        // SAFETY: the host staged immutable bytes in this retained window.
        let value = unsafe {
            core::slice::from_raw_parts(
                extent_va(string.source_gpa) as *const u8,
                string.len as usize,
            )
        };
        if index < request.argc as usize {
            argv.push(value);
        } else {
            envp.push(value);
        }
    }
    let stack = InitialStackSpec {
        entry: request.executable_entry,
        interpreter_base: request.interpreter_base,
        phdr: request.phdr,
        phent: request.phent,
        phnum: request.phnum,
        argv: &argv,
        envp: &envp,
        random: request.random,
        stack_top: request.stack_top,
        stack_size: request.stack_size,
        vdso: if request.image_features & carrick_core_abi::X86_INITIAL_HAS_VDSO != 0 {
            Some(image_regions.last()?.start)
        } else {
            None
        },
    };
    let source_root = carrick_el1::isa::x86::hardware_live_root().ok()?;
    if source_root.address().raw() != carrick_core_abi::X86_CPL0_BOOT_PML4_BASE {
        return None;
    }
    let mut source = GrantedFrames {
        grants,
        table_count: request.table_grant_count as usize,
        tables_taken: 0,
        data_taken: 0,
        current: None,
        publications: extent_va(request.publications_gpa) as *mut _,
        publication_capacity: publications.len(),
        published: 0,
        staged_end,
        extent_end: end,
    };
    let mm = NonZeroU64::new(request.mm_key)?;
    let generation = NonZeroU64::new(request.generation)?;
    // SAFETY: CPU 1 is stopped. The caller owns this unopened MM, the one
    // source root and the complete disjoint private frame grant transaction.
    let table_end = first_grant.checked_add(request.table_grant_count as u64 * PAGE)?;
    let loaded = match unsafe {
        install_initial_image(
            &InitialWords::production(first_grant, table_end),
            &mut source,
            source_root,
            mm,
            generation,
            &InitialImageSpec {
                regions: &image_regions,
                executable_region_count: request.executable_region_count as usize,
                entry: carrick_guest_arch::UserVa::new(request.entry),
                stack,
            },
        )
    } {
        Ok(loaded) => loaded,
        Err(InitialMmError::DescriptorIndeterminate) => {
            carrick_el1::isa::x86::fatal_entry_binding()
        }
        Err(_) => return None,
    };
    if loaded.publication_count != source.published {
        return None;
    }
    request.publication_count = source.published as u32;
    request.result_root_gpa = loaded.address.root.address().raw();
    request.result_rsp = loaded.stack_pointer;
    request.result_table_used = source.tables_taken as u32;
    request.result_data_used = source.data_taken as u32;
    request.result_initial_break = loaded.initial_break.raw();
    crate::table_span::admit_tables(
        first_grant,
        table_end,
        loaded.address,
        crate::table_span::ExtentTableLicense { working, reserve },
    );
    Some((request.entry, loaded.stack_pointer))
}

/// Build an exec successor's address space at CPL0 with the boot editor.
/// Its tables are reserved fork-stock frames, already inside the span boot
/// admitted, so unlike boot it admits nothing (`admit_tables` stays boot's
/// alone); and the shared supervisor entries come from `predecessor`, the
/// exec caller's root, not the bootstrap root.
///
/// # Safety
/// As for `install_initial_image`. The caller owns the unpublished successor
/// MM `mm`/`generation`; `predecessor` is the root of the caller's
/// authenticated live address context on this CPU; and `source` holds the
/// reserved stock tables and inventory data grants exclusively until the
/// successor is adopted or its build is cancelled.
pub unsafe fn build_x86_successor<S: InitialFrameSource>(
    source: &mut S,
    predecessor: RootGpa,
    mm: NonZeroU64,
    generation: NonZeroU64,
    image: &InitialImageSpec<'_>,
) -> Result<carrick_el1::isa::x86::initial_mm::InitialMmImage, InitialMmError> {
    let (start, end) =
        crate::table_span::admitted_tables().ok_or(InitialMmError::FrameUnavailable)?;
    // SAFETY: forwarded from this function's contract; the admitted span
    // covers every stock table and the predecessor's root.
    unsafe {
        install_initial_image(
            &InitialWords::production(start, end),
            source,
            predecessor,
            mm,
            generation,
            image,
        )
    }
}

core::arch::global_asm!(
    ".global carrick_x86_boot_iret",
    "carrick_x86_boot_iret:",
    "push 0x1b",
    "push rsi",
    "push 0x202",
    "push 0x23",
    "push rdi",
    // The first ELF entry has no finalizer to pass in RDX. The IRETQ frame
    // already owns RIP and RSP, so clear every other GPR before leaving CPL0.
    "xor eax, eax",
    "xor ebx, ebx",
    "xor ecx, ecx",
    "xor edx, edx",
    "xor esi, esi",
    "xor edi, edi",
    "xor ebp, ebp",
    "xor r8d, r8d",
    "xor r9d, r9d",
    "xor r10d, r10d",
    "xor r11d, r11d",
    "xor r12d, r12d",
    "xor r13d, r13d",
    "xor r14d, r14d",
    "xor r15d, r15d",
    "swapgs",
    "iretq",
);

// SAFETY: assembly iret trampoline defined in this compilation unit.
unsafe extern "C" {
    fn carrick_x86_boot_iret(entry: u64, stack: u64) -> !;
}

pub fn carrier_initial_boot<P: Personality>(request_va: u64) -> ! {
    P::on_boot();
    if request_va != X86_CPL0_INITIAL_EXTENT_VA {
        fatal_boot!();
    }
    // SAFETY: the carrier owns and retained this exact initialized request.
    let request = unsafe { &mut *(request_va as *mut X86InitialBootRequest) };
    let loaded = load(request);
    request.result_status = if loaded.is_some() {
        X86_INITIAL_BOOT_LOADED
    } else {
        X86_INITIAL_BOOT_REFUSED
    };
    // SAFETY: OUT is the carrier's privileged boot-completion doorbell. The
    // host authenticates descriptors and inventory before resuming this CPU.
    unsafe {
        core::arch::asm!("out dx, al", in("dx") X86_INITIAL_BOOT_PORT, in("rax") request_va, options(nostack, preserves_flags));
    }
    let Some((entry, stack)) = loaded else {
        fatal_boot!()
    };
    let Some(root) = RootGpa::page_aligned(FrameGpa::new(request.result_root_gpa)) else {
        fatal_boot!()
    };
    let Some(mm) = NonZeroU64::new(request.mm_key) else {
        fatal_boot!()
    };
    let Some(generation) = NonZeroU64::new(request.generation) else {
        fatal_boot!()
    };
    let context = carrick_guest_arch::AddressContext {
        root,
        mm: carrick_guest_arch::MmGeneration::new(mm),
        generation: carrick_guest_arch::ContextGeneration::new(generation),
    };
    if carrick_el1::isa::x86::X86Backend
        .install_context(context)
        .is_err()
    {
        loop {
            core::hint::spin_loop();
        }
    }
    // SAFETY: this physical stop exposes the installed CR3 to the carrier
    // before it publishes the stopped root image to the executor pool.
    unsafe {
        core::arch::asm!("out dx, al", in("dx") X86_INITIAL_RUNNER_READY_PORT, in("rax") request_va, options(nostack, preserves_flags));
    }
    {
        use carrick_guest_arch::InterruptBackend;
        let mut backend = carrick_el1::isa::x86::X86Backend;
        let zone = unsafe {
            &*(carrick_el1::isa::x86_kernel_layout().zone.raw()
                as *const carrick_el1::memory::reservations::X86Cpl0Zone)
        };
        let capabilities = zone
            .carrier_capabilities()
            .unwrap_or_else(|| fatal_boot!("carrier capabilities missing at CPL0 boot"));
        let freq = backend
            .frequency()
            .unwrap_or_else(|_| fatal_boot!("carrier counter frequency missing at CPL0 boot"));
        if freq != capabilities.counter_frequency() {
            fatal_boot!("carrier counter frequency mismatch at CPL0 boot");
        }
        zone.publish_counter_frequency(freq);
        // The carrier's CPU topology, before any guest instruction: the
        // affinity venue and the root's initial mask read it. The host chose
        // it from the one neutral source (#3585) and stamped it in the
        // capabilities; the image's per-CPU capacity only bounds it.
        let cpus = usize::from(capabilities.cpu_count().get().get());
        if cpus > carrick_el1::isa::x86::context::native::CPL0_MAX_CPUS {
            fatal_boot!("carrier CPU count exceeds the CPL0 per-CPU capacity");
        }
        zone.publish_carrier_cpu_count(cpus);
        if let Ok(now) = backend.counter() {
            let slot = carrick_sched_core::SlotId::new(0);
            zone.cpu_enter_user(slot, zone.current_record_ref(slot), now);
        }
    }
    // The first entry to user owes no reschedule IPI (#3083): the host
    // zeroes `CpuBinding::owed_resched`, and nothing on this boot path
    // sends one, so it needs no last-chance delivery.
    // SAFETY: after host acknowledgement, the exact MM is published and the
    // user selectors/entry/stack came from the guest-owned image transaction.
    unsafe { carrick_x86_boot_iret(entry, stack) }
}

/// The physical peer enters the same resident scheduler after boot settlement.
/// It owns no process row until switch_in_full transfers a runnable claim.
pub fn carrier_peer_boot<P: Personality>() -> ! {
    let Some(binding) = carrick_el1::isa::x86::context::current_cpu_binding() else {
        fatal_boot!()
    };
    // Every non-boot CPU of the carrier's topology enters here (#3585). The
    // host stamped that topology in the capabilities before any guest boot
    // instruction; the boot CPU may not have published its zone copy yet.
    let layout = carrick_el1::isa::x86_kernel_layout();
    // SAFETY: physical bootstrap initialized and retains the compact zone.
    let zone =
        unsafe { &*(layout.zone.raw() as *const carrick_el1::memory::reservations::X86Cpl0Zone) };
    let Some(capabilities) = zone.carrier_capabilities() else {
        fatal_boot!()
    };
    let cpus = usize::from(capabilities.cpu_count().get().get());
    if binding.cpu_slot == 0
        || binding.cpu_slot as usize >= cpus
        || cpus > carrick_el1::isa::x86::context::native::CPL0_MAX_CPUS
    {
        fatal_boot!();
    }
    // Contiguous scheduler CPU IDs `0..cpus`, as the zone publishes them.
    let online = u64::MAX >> (64 - cpus);
    let Ok(slot_index) = u8::try_from(binding.cpu_slot) else {
        fatal_boot!()
    };
    // SAFETY: initial boot has published and physically settled this retained
    // request before the host admits the peer entry. It stays immutable here.
    let request = unsafe { &*(X86_CPL0_INITIAL_EXTENT_VA as *const X86InitialBootRequest) };
    if request.result_status != X86_INITIAL_BOOT_LOADED {
        fatal_boot!();
    }
    let Some(root) = RootGpa::page_aligned(FrameGpa::new(request.result_root_gpa)) else {
        fatal_boot!()
    };
    let Some(mm) = NonZeroU64::new(request.mm_key) else {
        fatal_boot!()
    };
    let Some(generation) = NonZeroU64::new(request.generation) else {
        fatal_boot!()
    };
    let context = carrick_guest_arch::AddressContext {
        root,
        mm: carrick_guest_arch::MmGeneration::new(mm),
        generation: carrick_guest_arch::ContextGeneration::new(generation),
    };
    if carrick_el1::isa::x86::X86Backend
        .install_context(context)
        .is_err()
    {
        fatal_boot!();
    }
    let slot = carrick_sched_core::SlotId::new(slot_index);
    // Peer CPUs may already scan idle work, so this boot's lock-taking
    // operations can owe them a pass (#3083): send it by IPI before idling.
    let passes = carrick_sched_core::OwedPasses::new();
    zone.drive(slot, u64::from(binding.cpu_slot) + 1, &passes);
    zone.publish_slot(slot, mm.get(), Some(binding.cpu_slot), online, &passes);
    zone.enter_guest(slot);
    crate::entry::user_fault_gate::install_persistent();
    let idle = zone.enter_idle(slot, true, &passes);
    carrick_el1::substrate::sched::object_wait::deliver_owed_passes(zone, slot, passes);
    if !idle {
        fatal_boot!();
    }
    // SAFETY: slot publication and its shared sleep guard precede this
    // physical readiness notification; the host admits CPU0 only afterwards.
    unsafe {
        core::arch::asm!("out dx, al", in("dx") carrick_el1_abi::NATIVE_PEER_READY_PORT, in("rax") u64::from(binding.cpu_slot), options(nostack, preserves_flags));
    }
    P::schedule(slot)
}
