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
use carrick_softcpu_aarch64::handler::{CodeGeneration, GuestMemory, MemoryFault};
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
        if !frame.raw().is_multiple_of(PAGE_SIZE_4K) {
            return Err(MemoryFault {
                address: VirtualAddress(frame.raw()),
            });
        }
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
        if !frame.raw().is_multiple_of(PAGE_SIZE_4K) {
            return Err(MemoryFault {
                address: VirtualAddress(frame.raw()),
            });
        }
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

    fn inline_ram_slots(
        &mut self,
        reads: [Option<FrameGpa>; 2],
        writes: [Option<FrameGpa>; 2],
    ) -> carrick_softcpu_aarch64::handler::InlineRamSlots<'_> {
        self.stage2.inline_ram_slots(reads, writes)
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
        let fresh = SoftMemory::new().expect("allocate SoftMemory");
        let fresh_domain = fresh.code_cache_domain().expect("SoftMemory::new domain");
        assert_eq!(fresh.stage2().code_cache_domain(), Some(fresh_domain));

        let stage2 = SoftStage2::new().expect("allocate SoftStage2");
        let expected_domain = stage2.code_cache_domain().expect("stage2 domain");
        let mut memory = SoftMemory::from_stage2(stage2);
        assert_eq!(memory.code_cache_domain(), Some(expected_domain));
        assert_eq!(memory.stage2().code_cache_domain(), Some(expected_domain));

        let frame = FrameGpa::new(0x0040_0000);
        let addr = VirtualAddress(frame.raw());
        memory.map_zero(frame).expect("map zero page");
        assert!(memory.map_zero(FrameGpa::new(frame.raw() + 16)).is_err());
        assert!(memory.unmap_frame(FrameGpa::new(frame.raw() + 16)).is_err());

        let nop = 0xd503_201fu32.to_le_bytes();
        memory.write(addr, &nop).expect("write code bytes");
        memory
            .map_zero(frame)
            .expect("map_zero preserves existing mapping");
        let mut readback = [0u8; 4];
        memory.read(addr, &mut readback).expect("read back bytes");
        assert_eq!(readback, nop);

        let gen1 = memory.mark_code_page(frame).expect("mark RWX code page");
        assert_eq!(memory.code_generation(frame), Some(gen1));
        assert_eq!(memory.stage2().code_generation(frame), Some(gen1));
        let (reads, writes) = memory
            .inline_ram_slots([Some(frame), Some(frame)], [Some(frame), Some(frame)])
            .ptrs();
        assert_ne!(reads[0], 0, "code page remains readable in slot 0");
        assert_ne!(reads[1], 0, "code page remains readable in slot 1");
        assert_eq!(
            writes,
            [0, 0],
            "code page must never get a write loan in either slot"
        );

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
            .expect("NX");
        assert_eq!(memory.code_generation(frame), None);
        assert!(memory.fetch(addr, &mut readback).is_err());
        let abort = memory.stage2().last_abort().expect("fetch abort");
        assert_eq!(abort.access, Stage2AbortAccess::Fetch);
        assert_eq!(abort.reason, Stage2AbortReason::PermissionDenied);

        memory
            .stage2_mut()
            .protect_stage2(
                frame.raw(),
                PAGE_SIZE_4K,
                MemPerms {
                    read: true,
                    write: false,
                    exec: false,
                },
            )
            .expect("RO");
        let mutated = [0xaa, 0xbb, 0xcc, 0xdd];
        assert!(memory.write(addr, &mutated).is_err());
        memory
            .read(addr, &mut readback)
            .expect("read back unchanged bytes after denied write");
        assert_eq!(readback, nop);
        let abort = memory.stage2().last_abort().expect("write abort");
        assert_eq!(abort.access, Stage2AbortAccess::Write);
        assert_eq!(abort.reason, Stage2AbortReason::PermissionDenied);
        let (reads, writes) = memory
            .inline_ram_slots([Some(frame), Some(frame)], [Some(frame), Some(frame)])
            .ptrs();
        assert_ne!(reads[0], 0, "stage-2 RO page remains readable in slot 0");
        assert_ne!(reads[1], 0, "stage-2 RO page remains readable in slot 1");
        assert_eq!(
            writes,
            [0, 0],
            "stage-2 RO page must never receive a write loan in slot 0 or slot 1"
        );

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
            .expect("RWX");
        let gen2 = memory.mark_code_page(frame).expect("re-mark");
        assert!(gen2.0 > gen1.0);
        memory.write(addr, &nop).expect("guest write");
        let gen3 = memory
            .code_generation(frame)
            .expect("gen after guest write");
        assert!(gen3.0 > gen2.0);
        assert_eq!(memory.stage2().code_generation(frame), Some(gen3));
        memory
            .stage2_mut()
            .write_gpa_bytes(frame.raw(), &nop)
            .expect("host write");
        let gen_host = memory.code_generation(frame).expect("gen after host write");
        assert!(gen_host.0 > gen3.0);
        assert_eq!(memory.stage2().code_generation(frame), Some(gen_host));

        let multi_base = 0x0080_0000u64;
        memory
            .stage2_mut()
            .map_owned_anonymous(
                multi_base,
                PAGE_SIZE_4K * 2,
                MemPerms {
                    read: true,
                    write: true,
                    exec: false,
                },
                false,
            )
            .expect("2-page window");
        let f0 = FrameGpa::new(multi_base);
        let f1 = FrameGpa::new(multi_base + PAGE_SIZE_4K);
        let misaligned = FrameGpa::new(multi_base + 16);
        let (reads, writes) = memory
            .inline_ram_slots([Some(f0), Some(f1)], [Some(f1), Some(f0)])
            .ptrs();
        assert_ne!(reads[0], 0);
        assert_ne!(reads[1], 0);
        assert_eq!(reads[0], writes[1]);
        assert_eq!(reads[1], writes[0]);
        assert_ne!(reads[0], reads[1]);

        let (reads, writes) = memory
            .inline_ram_slots([Some(misaligned), None], [None, None])
            .ptrs();
        assert_eq!(reads[0], 0, "misaligned read frame refused in slot 0");
        assert_eq!(writes, [0, 0]);

        let (reads, writes) = memory
            .inline_ram_slots([None, Some(misaligned)], [None, None])
            .ptrs();
        assert_eq!(reads[1], 0, "misaligned read frame refused in slot 1");
        assert_eq!(writes, [0, 0]);

        let (reads, writes) = memory
            .inline_ram_slots([None, None], [Some(misaligned), None])
            .ptrs();
        assert_eq!(reads, [0, 0]);
        assert_eq!(writes[0], 0, "misaligned write frame refused in slot 0");

        let (reads, writes) = memory
            .inline_ram_slots([None, None], [None, Some(misaligned)])
            .ptrs();
        assert_eq!(reads, [0, 0]);
        assert_eq!(writes[1], 0, "misaligned write frame refused in slot 1");

        // Non-code data page demoted to stage-2 RO: must be refused in both
        // write slots solely by stage-2 write permission (is_code_page is false).
        memory
            .stage2_mut()
            .protect_stage2(
                f1.raw(),
                PAGE_SIZE_4K,
                MemPerms {
                    read: true,
                    write: false,
                    exec: false,
                },
            )
            .expect("protect non-code f1 RO");
        let (reads, writes) = memory
            .inline_ram_slots([Some(f0), Some(f1)], [Some(f0), Some(f1)])
            .ptrs();
        assert_ne!(reads[0], 0);
        assert_ne!(reads[1], 0);
        assert_ne!(writes[0], 0, "RW f0 still writable in slot 0");
        assert_eq!(
            writes[1], 0,
            "stage-2 RO non-code f1 must never receive a write loan in slot 1"
        );
        let (reads, writes) = memory
            .inline_ram_slots([Some(f1), Some(f0)], [Some(f1), Some(f0)])
            .ptrs();
        assert_ne!(reads[0], 0);
        assert_ne!(reads[1], 0);
        assert_eq!(
            writes[0], 0,
            "stage-2 RO non-code f1 must never receive a write loan in slot 0"
        );
        assert_ne!(writes[1], 0, "RW f0 still writable in slot 1");

        memory.unmap_frame(frame).expect("unmap");
        memory.unmap_frame(frame).expect("idempotent unmap");
        assert_eq!(memory.code_generation(frame), None);
        assert!(memory.read(addr, &mut readback).is_err());

        memory.map_zero(frame).expect("remap");
        memory.read(addr, &mut readback).expect("read remapped");
        assert_eq!(readback, [0u8; 4]);
        let gen4 = memory.mark_code_page(frame).expect("fresh incarnation");
        assert!(gen4.0 > gen_host.0);
    }

    fn collect_rs_files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        for entry in std::fs::read_dir(dir).expect("read src dir") {
            let path = entry.expect("dir entry").path();
            if path.is_dir() {
                collect_rs_files(&path, out);
            } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
                out.push(path);
            }
        }
    }

    #[test]
    fn soft_stage2_is_the_only_extent_table_owner_in_crate() {
        let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let src_dir = manifest_dir.join("src");
        let mut files = Vec::new();
        collect_rs_files(&src_dir, &mut files);
        files.sort();
        let mut extent_table_owners = Vec::new();
        for path in files {
            let rel = path
                .strip_prefix(&src_dir)
                .expect("rel")
                .to_string_lossy()
                .into_owned();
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
                extent_table_owners.push((rel.clone(), count));
            }
            let without_id = code.replace("ExtentTableId", "");
            if rel == "facade.rs" {
                assert_eq!(
                    without_id.matches("ExtentTable").count(),
                    4,
                    "facade.rs must reference ExtentTable only in its import, SoftStage2 field, single ExtentTable::new(), and install error text"
                );
            } else {
                assert!(
                    !without_id.contains("ExtentTable"),
                    "{rel} must not reference or alias ExtentTable; SoftStage2 in facade.rs is the sole owner"
                );
            }
        }
        assert_eq!(
            extent_table_owners,
            vec![("facade.rs".to_owned(), 1)],
            "SoftStage2 in facade.rs must be the sole ExtentTable owner"
        );
    }
}
