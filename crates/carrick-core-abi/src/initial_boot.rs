//! Host-to-CPL0 initial-image request. All addresses are GPAs in retained
//! carrier memory; the guest validates each span before dereferencing its
//! supervisor direct alias. No host pointer crosses this record.

pub const X86_INITIAL_BOOT_MAGIC: u64 = u64::from_le_bytes(*b"CXRUN001");
pub const X86_INITIAL_BOOT_VERSION: u32 = 10;
pub const X86_INITIAL_BOOT_HEADER_GPA: u64 = 0x10_1000;
pub const X86_INITIAL_BOOT_PORT: u16 = 0xc6;
/// Physical stop after the initial MM is installed, before entering EL0.
pub const X86_INITIAL_RUNNER_READY_PORT: u16 = 0xd7;
pub const X86_INITIAL_MAX_REGIONS: usize = 32;
pub const X86_INITIAL_MAX_STRINGS: usize = 256;
/// Empty control storage retained by the carrier for the initial native root's
/// on-demand thread stock. No task identity or runnable record is preseeded.
pub const X86_CPL0_ROOT_THREAD_CONTROLS_OFFSET: u64 = 0xb000;
pub const X86_CPL0_ROOT_THREAD_CONTROLS_SIZE: u64 = 0x1000;
/// The kernel counters page (`carrick_el1_abi::Counters`) in CPL0's retained
/// metadata, below the reservations: the guest kernel and the carrier both
/// derive it from here.
pub const X86_CPL0_COUNTERS_OFFSET: u64 = 0x1_0000;
/// CPL0's retained metadata binds the neutral reservation and zone owners
/// into one virtual region so root release authenticates the exact zone.
pub const X86_CPL0_RESERVATIONS_OFFSET: u64 = 0x2_0000;
pub const X86_CPL0_ZONE_OFFSET: u64 = 0x40_0000;
/// Physical base of the retained CPL0 metadata region.
pub const X86_CPL0_BOOT_GDT_BASE: u64 = 0x70_0000;
pub const X86_CPL0_BOOT_PML4_BASE: u64 = 0x80_0000;
pub const X86_CPL0_METADATA_GPA: u64 = 0x100_0000;

pub const X86_INITIAL_BOOT_PENDING: u32 = 0;
pub const X86_INITIAL_BOOT_LOADED: u32 = 1;
pub const X86_INITIAL_BOOT_REFUSED: u32 = 2;

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct X86InitialBootHeader {
    pub magic: u64,
    pub version: u32,
    pub reserved: u32,
    pub entry_va: u64,
    pub peer_entry_va: u64,
    pub layout_hash: u64,
}

/// Both time pages are present in the image and may be advertised through auxv.
pub const X86_INITIAL_HAS_VDSO: u32 = 1;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct X86InitialBootRequest {
    pub magic: u64,
    pub version: u32,
    pub region_count: u32,
    pub entry: u64,
    pub phdr: u64,
    pub phent: u16,
    pub phnum: u16,
    pub argc: u16,
    pub envc: u16,
    pub regions_gpa: u64,
    pub strings_gpa: u64,
    pub grants_gpa: u64,
    pub table_grant_count: u32,
    pub data_grant_count: u32,
    pub publications_gpa: u64,
    pub publication_capacity: u32,
    pub publication_count: u32,
    pub stack_top: u64,
    pub stack_size: u64,
    pub random: [u8; 16],
    pub result_root_gpa: u64,
    pub result_rsp: u64,
    pub result_status: u32,
    pub extent_pages: u32,
    pub mm_key: u64,
    pub generation: u64,
    pub result_table_used: u32,
    pub result_data_used: u32,
    /// Guest MM owner's first byte beyond the executable's highest PT_LOAD page.
    pub result_initial_break: u64,
    pub executable_entry: u64,
    pub interpreter_base: u64,
    /// The region prefix belonging to the executable, excluding PT_INTERP.
    pub executable_region_count: u32,
    pub image_features: u32,
    /// Shared host/guest layout fingerprint authenticated before publication.
    pub layout_hash: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct X86InitialBootRegion {
    pub start: u64,
    pub len: u64,
    pub initialized_offset: u64,
    pub source_gpa: u64,
    pub initialized_len: u64,
    /// Bit 0 read, bit 1 write, bit 2 execute. User access is mandatory.
    pub permissions: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct X86InitialBootString {
    pub source_gpa: u64,
    pub len: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct X86InitialBootGrant {
    pub gpa: u64,
    pub frame_id: u64,
    pub mapping_id: u64,
    pub owner_generation: u64,
    pub inventory_revision: u64,
}

const _: () = {
    assert!(core::mem::size_of::<X86InitialBootHeader>() == 40);
    assert!(core::mem::size_of::<X86InitialBootRequest>() == 208);
    assert!(core::mem::align_of::<X86InitialBootRequest>() == 8);
    assert!(core::mem::offset_of!(X86InitialBootRequest, magic) == 0);
    assert!(core::mem::offset_of!(X86InitialBootRequest, region_count) == 12);
    assert!(core::mem::offset_of!(X86InitialBootRequest, regions_gpa) == 40);
    assert!(core::mem::offset_of!(X86InitialBootRequest, grants_gpa) == 56);
    assert!(core::mem::offset_of!(X86InitialBootRequest, publications_gpa) == 72);
    assert!(core::mem::offset_of!(X86InitialBootRequest, random) == 104);
    assert!(core::mem::offset_of!(X86InitialBootRequest, result_status) == 136);
    assert!(core::mem::offset_of!(X86InitialBootRequest, mm_key) == 144);
    assert!(core::mem::offset_of!(X86InitialBootRequest, result_table_used) == 160);
    assert!(core::mem::offset_of!(X86InitialBootRequest, executable_entry) == 176);
    assert!(core::mem::offset_of!(X86InitialBootRequest, interpreter_base) == 184);
    assert!(core::mem::offset_of!(X86InitialBootRequest, executable_region_count) == 192);
    assert!(core::mem::size_of::<X86InitialBootRegion>() == 48);
    assert!(core::mem::offset_of!(X86InitialBootRegion, source_gpa) == 24);
    assert!(core::mem::size_of::<X86InitialBootString>() == 16);
    assert!(core::mem::size_of::<X86InitialBootGrant>() == 40);
    assert!(core::mem::offset_of!(X86InitialBootGrant, inventory_revision) == 32);
};

/// Retained initial-image frames use their own supervisor alias, never the
/// short bootstrap direct window. The full 512 MiB budget fits here.
pub const X86_CPL0_INITIAL_EXTENT_VA: u64 = 0xffff_fffe_0000_0000;
/// The image follows the actual shared scheduler geometry, rather than a
/// fixed gap that a new notification domain could silently outgrow.
pub const X86_CPL0_INITIAL_EXTENT_GPA: u64 = (X86_CPL0_METADATA_GPA
    + X86_CPL0_ZONE_OFFSET
    + core::mem::size_of::<carrick_sched_core::ZoneTables<carrick_sched_core::ParkedContextWords>>()
        as u64)
    .next_multiple_of(0x20_0000);
pub const X86_CPL0_INITIAL_EXTENT_MAX_SIZE: u64 = 0x2000_0000;
