//! Single-owner physical RAM facade over [`SoftStage2`].
//!
//! [`SoftStage2`] is the sole owner of `carrick-softmmu::ExtentTable` in
//! `carrick-softcpu-aarch64-host` (#2683). `SoftMemory` holds a `SoftStage2`
//! and delegates every `GuestMemory` read, fetch, write, inline-RAM, permission
//! check, and code-page generation query directly to it so stage-2 permissions
//! and code generations can never diverge.

use crate::facade::SoftStage2;
use carrick_guest_arch::FrameGpa;
use carrick_hal::MemPerms;
use carrick_hal::trap::TrapError;
use carrick_softcpu_aarch64::handler::{CodeGeneration, GuestMemory, InlineRam, MemoryFault};
use carrick_softcpu_aarch64::state::VirtualAddress;
use carrick_softmmu::{ExtentTableId, PAGE_SIZE_4K};

/// Sparse 4 KiB RAM facade backed directly by [`SoftStage2`].
///
/// Loader and guest writes use the same `SoftStage2` mutation path. A mutable
/// borrow for dispatch excludes all external writes and extent edits.
pub struct SoftMemory {
    stage2: SoftStage2,
}

impl SoftMemory {
    pub fn new() -> Result<Self, TrapError> {
        Ok(Self {
            stage2: SoftStage2::new()?,
        })
    }

    #[must_use]
    pub const fn from_stage2(stage2: SoftStage2) -> Self {
        Self { stage2 }
    }

    #[must_use]
    pub const fn stage2(&self) -> &SoftStage2 {
        &self.stage2
    }

    #[must_use]
    pub const fn stage2_mut(&mut self) -> &mut SoftStage2 {
        &mut self.stage2
    }

    #[must_use]
    pub fn into_stage2(self) -> SoftStage2 {
        self.stage2
    }

    /// Back an aligned 4 KiB physical page with zeroes in `SoftStage2`. An
    /// existing mapping and its contents are preserved.
    pub fn map_zero(&mut self, frame: FrameGpa) -> Result<(), MemoryFault> {
        if self.stage2.has_mapped_frame(frame) {
            return Ok(());
        }
        self.stage2
            .map_owned_anonymous(
                frame.raw(),
                PAGE_SIZE_4K,
                MemPerms {
                    read: true,
                    write: true,
                    exec: true,
                },
                false,
            )
            .map(|_| ())
            .map_err(|_| MemoryFault {
                address: VirtualAddress(frame.raw()),
            })
    }

    /// Retire one 4 KiB frame through `SoftStage2` before releasing its
    /// backing. Reinstalling the physical page gets a fresh code incarnation.
    pub fn unmap_frame(&mut self, frame: FrameGpa) -> Result<(), MemoryFault> {
        if !self.stage2.has_mapped_frame(frame) {
            return Ok(());
        }
        self.stage2
            .unmap_stage2_range(frame.raw(), PAGE_SIZE_4K)
            .map_err(|_| MemoryFault {
                address: VirtualAddress(frame.raw()),
            })
    }
}

impl GuestMemory for SoftMemory {
    fn stage1_is_local(&self) -> bool {
        self.stage2.stage1_is_local()
    }

    fn code_cache_domain(&self) -> Option<ExtentTableId> {
        self.stage2.code_cache_domain()
    }

    fn read(&mut self, address: VirtualAddress, bytes: &mut [u8]) -> Result<(), MemoryFault> {
        self.stage2.read(address, bytes)
    }

    fn fetch(&mut self, address: VirtualAddress, bytes: &mut [u8]) -> Result<(), MemoryFault> {
        self.stage2.fetch(address, bytes)
    }

    fn write(&mut self, address: VirtualAddress, bytes: &[u8]) -> Result<(), MemoryFault> {
        self.stage2.write(address, bytes)
    }

    fn inline_ram(&mut self, read: Option<FrameGpa>, write: Option<FrameGpa>) -> InlineRam<'_> {
        self.stage2.inline_ram(read, write)
    }

    fn invalidate_code_frame(&mut self, frame: FrameGpa) -> Result<bool, MemoryFault> {
        self.stage2.invalidate_code_frame(frame)
    }

    fn mark_code_page(&mut self, frame: FrameGpa) -> Option<CodeGeneration> {
        self.stage2.mark_code_page(frame)
    }

    fn code_generation(&self, frame: FrameGpa) -> Option<CodeGeneration> {
        self.stage2.code_generation(frame)
    }
}

#[cfg(test)]
mod tests {
    use super::SoftMemory;
    use crate::facade::{SoftStage2, Stage2AbortAccess, Stage2AbortReason};
    use carrick_guest_arch::FrameGpa;
    use carrick_hal::MemPerms;
    use carrick_softcpu_aarch64::handler::GuestMemory;
    use carrick_softcpu_aarch64::state::VirtualAddress;
    use carrick_softmmu::PAGE_SIZE_4K;

    #[test]
    fn soft_memory_shares_single_extent_table_domain_with_soft_stage2() {
        let stage2 = SoftStage2::new().expect("allocate SoftStage2");
        let expected_domain = stage2.code_cache_domain().expect("stage2 domain");
        let mut memory = SoftMemory::from_stage2(stage2);
        assert_eq!(memory.code_cache_domain(), Some(expected_domain));
        assert_eq!(memory.stage2().code_cache_domain(), Some(expected_domain));

        let frame = FrameGpa::new(0x0040_0000);
        let addr = VirtualAddress(frame.raw());
        memory.map_zero(frame).expect("map zero page");

        // Write through SoftMemory and verify map_zero is idempotent.
        let nop = 0xd503_201fu32.to_le_bytes();
        memory.write(addr, &nop).expect("write code bytes");
        memory
            .map_zero(frame)
            .expect("map_zero preserves existing mapping");
        let mut readback = [0u8; 4];
        memory.read(addr, &mut readback).expect("read back bytes");
        assert_eq!(readback, nop);

        // Code-page generation is shared with SoftStage2.
        let gen1 = memory.mark_code_page(frame).expect("mark RWX code page");
        assert_eq!(memory.code_generation(frame), Some(gen1));
        assert_eq!(memory.stage2().code_generation(frame), Some(gen1));

        // Stage-2 permission removal revokes fetch and code generation in SoftMemory.
        memory
            .stage2_mut()
            .protect_stage2(
                frame.raw(),
                PAGE_SIZE_4K,
                MemPerms {
                    read: true,
                    write: true,
                    exec: false,
                },
            )
            .expect("remove execute permission");
        assert_eq!(memory.code_generation(frame), None);
        assert!(memory.fetch(addr, &mut readback).is_err());
        let abort = memory.stage2().last_abort().expect("stage2 abort recorded");
        assert_eq!(abort.access, Stage2AbortAccess::Fetch);
        assert_eq!(abort.reason, Stage2AbortReason::PermissionDenied);

        // Re-enabling execute and mutating via guest write / host write_gpa_bytes
        // both advance the same ExtentTable generation.
        memory
            .stage2_mut()
            .protect_stage2(
                frame.raw(),
                PAGE_SIZE_4K,
                MemPerms {
                    read: true,
                    write: true,
                    exec: true,
                },
            )
            .expect("restore RWX");
        let gen2 = memory.mark_code_page(frame).expect("re-mark code page");
        assert!(gen2.0 > gen1.0);
        memory.write(addr, &nop).expect("guest write bumps gen");
        let gen3 = memory
            .code_generation(frame)
            .expect("code generation bumped after guest write");
        assert!(gen3.0 > gen2.0);
        assert_eq!(memory.stage2().code_generation(frame), Some(gen3));
        memory
            .stage2_mut()
            .write_gpa_bytes(frame.raw(), &nop)
            .expect("host write_gpa_bytes bumps gen");
        let gen_host = memory
            .code_generation(frame)
            .expect("code generation bumped after host write");
        assert!(gen_host.0 > gen3.0);
        assert_eq!(memory.stage2().code_generation(frame), Some(gen_host));

        // Unmapping retires the frame cleanly; repeated unmap is idempotent;
        // re-mapping gets a fresh zeroed frame and fresh code incarnation.
        memory.unmap_frame(frame).expect("unmap frame");
        memory.unmap_frame(frame).expect("idempotent second unmap");
        assert_eq!(memory.code_generation(frame), None);
        assert!(memory.read(addr, &mut readback).is_err());

        memory.map_zero(frame).expect("remap zero frame");
        memory
            .read(addr, &mut readback)
            .expect("read remapped zero");
        assert_eq!(readback, [0u8; 4]);
        let gen4 = memory.mark_code_page(frame).expect("fresh incarnation");
        assert!(gen4.0 > gen_host.0);
    }

    #[test]
    fn soft_stage2_is_the_only_extent_table_owner_in_crate() {
        let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let src_dir = manifest_dir.join("src");
        let mut extent_table_owners = Vec::new();
        for entry in std::fs::read_dir(&src_dir).expect("read src dir") {
            let path = entry.expect("dir entry").path();
            if path.extension().and_then(|e| e.to_str()) != Some("rs") {
                continue;
            }
            let content = std::fs::read_to_string(&path).expect("read src file");
            let prod = content
                .split(
                    "
#[cfg(test)]
mod tests",
                )
                .next()
                .unwrap_or(&content);
            let code: String = prod
                .lines()
                .map(|l| l.split("//").next().unwrap_or(""))
                .collect::<Vec<_>>()
                .join(
                    "
",
                );
            let count = code.matches("ExtentTable::new(").count();
            if count > 0 {
                extent_table_owners.push((
                    path.file_name()
                        .expect("file name")
                        .to_string_lossy()
                        .into_owned(),
                    count,
                ));
            }
            if path.file_name().and_then(|n| n.to_str()) == Some("memory.rs") {
                assert!(
                    !code.contains("ExtentTable::"),
                    "memory.rs must not construct or mirror ExtentTable; SoftStage2 is the sole owner"
                );
            }
        }
        assert_eq!(
            extent_table_owners,
            vec![("facade.rs".to_owned(), 1)],
            "SoftStage2 in facade.rs must be the sole ExtentTable owner in carrick-softcpu-aarch64-host"
        );
    }
}
