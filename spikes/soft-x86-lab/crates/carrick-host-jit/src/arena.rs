//! The shared code arena (#3710): translated blocks are published into large
//! shared regions instead of one mapping each.
//!
//! **Shape.** A region is [`REGION_BYTES`] of anonymous shared memory (a
//! `memfd`), mapped once, read and execute only, for its whole life. A block
//! takes a slot of whole [`SLOT_QUANTUM`]s in a region. Dropping its
//! [`ArenaCode`] returns the slot for reuse at once (adjacent free slots
//! merge), and a region with no live block is unmapped and its memory handed
//! back to the host; at most one empty region is kept, so a working set that
//! sits on a region boundary does not map and unmap on every block.
//!
//! **W^X.** Code bytes reach a region through `pwrite` on its backing
//! descriptor, never through a store. The arena therefore holds no writable
//! mapping of code at all, at any time: not a second alias, and not a
//! transient one. This is stronger than the per-block `mprotect` it replaces
//! (which made each mapping writable while its block was copied in) and
//! stronger than a permanent writable alias (which an arbitrary-write
//! primitive could use to change live code from user mode). Changing arena
//! code takes a system call on a descriptor only this arena holds
//! (`O_CLOEXEC`, never handed out), and no `mprotect` is ever made, so no
//! page is writable and executable through one mapping or through two.
//!
//! **Cost.** Publishing a block is one `pwrite` and, on arm64, the
//! instruction-cache maintenance for its bytes. It edits no mapping, so it
//! sends no TLB shootdown to sibling threads. A region costs one `mmap` when
//! it is created and one `munmap` when it is released.
//!
//! **Host fork.** A region is shared memory, so a child of a host `fork`
//! sees the parent's regions and holds its backing descriptors: it must not
//! publish or drop blocks, or it would write the parent's code. No soft CPU
//! forks the host: a guest `fork` creates no host process.
//!
//! **Reuse is safe because a slot is owned.** A slot is free only once its
//! [`ArenaCode`] has dropped, and whoever may still run a block holds its
//! `ArenaCode` (the block cache entry, or a native link's owner slot). New
//! bytes in a reused slot are published to instruction fetch before their
//! address is returned.

use crate::publish::publish_instructions;
use crate::sys;
use std::collections::BTreeMap;
use std::os::fd::OwnedFd;
use std::ptr::NonNull;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

/// Bytes in one shared region. A block larger than this gets a region of
/// its own, rounded up to [`REGION_GRAIN`].
pub const REGION_BYTES: usize = 2 << 20;
/// Slot size and alignment: a host cache line, so two blocks never share one.
pub const SLOT_QUANTUM: usize = 64;
/// Size grain of an oversized block's own region: a multiple of every host
/// page size this crate publishes on (4, 16 and 64 KiB).
pub const REGION_GRAIN: usize = 64 << 10;
/// The largest block the arena takes.
pub const MAX_BLOCK_BYTES: usize = 1 << 30;

/// Why a block was not published. No slot is taken in any case; a region
/// mapped for the attempt stays as the arena's one empty region.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArenaError {
    /// No bytes, or more than [`MAX_BLOCK_BYTES`].
    Size,
    /// The host refused a region (no anonymous executable shared memory on
    /// this host, or it is out of memory or address space).
    Allocate,
    /// The bytes could not be written, or this host has no instruction
    /// publication ([`crate::PublishError::UnsupportedHost`]).
    Publish,
}

/// What the arena holds now.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ArenaCensus {
    /// Regions mapped, the kept empty one included.
    pub regions: usize,
    /// Bytes mapped executable: what the arena holds of the host's address
    /// space, and the bound on what it holds of its memory.
    pub mapped_bytes: usize,
    /// High-water mark of `mapped_bytes`.
    pub peak_mapped_bytes: usize,
    /// Bytes in live slots.
    pub live_bytes: usize,
    /// Live blocks.
    pub live_blocks: usize,
    /// Regions created over the arena's life (one `mmap` each).
    pub regions_created: u64,
    /// Regions released over the arena's life (one `munmap` each).
    pub regions_released: u64,
}

struct Region {
    exec: NonNull<u8>,
    backing: OwnedFd,
    size: usize,
    /// Everything at or above this offset has never been handed out since
    /// the region was last empty.
    bump: usize,
    live: usize,
    /// Free slots below `bump`, by offset; neighbours are merged.
    free: BTreeMap<usize, usize>,
    free_bytes: usize,
}

impl Region {
    fn new(size: usize) -> Option<Self> {
        let backing = backing::create(size)?;
        let exec = backing::map_executable(&backing, size)?;
        Some(Self {
            exec,
            backing,
            size,
            bump: 0,
            live: 0,
            free: BTreeMap::new(),
            free_bytes: 0,
        })
    }

    fn take_fresh(&mut self, need: usize) -> Option<usize> {
        let end = self.bump.checked_add(need)?;
        if end > self.size {
            return None;
        }
        let offset = self.bump;
        self.bump = end;
        self.live += 1;
        Some(offset)
    }

    fn take_freed(&mut self, need: usize) -> Option<usize> {
        if self.free_bytes < need {
            return None;
        }
        let (&offset, &len) = self.free.iter().find(|&(_, &len)| len >= need)?;
        self.free.remove(&offset);
        if len > need {
            self.free.insert(offset + need, len - need);
        }
        self.free_bytes -= need;
        self.live += 1;
        Some(offset)
    }

    /// Return a slot. The region is not empty afterwards.
    fn give_back(&mut self, offset: usize, len: usize) {
        if offset + len == self.bump {
            self.bump = offset;
            while let Some((&last, &last_len)) = self.free.last_key_value()
                && last + last_len == self.bump
            {
                self.free.remove(&last);
                self.free_bytes -= last_len;
                self.bump = last;
            }
            return;
        }
        let (mut start, mut merged) = (offset, len);
        if let Some((&before, &before_len)) = self.free.range(..offset).next_back()
            && before + before_len == offset
        {
            self.free.remove(&before);
            start = before;
            merged += before_len;
        }
        if let Some(after_len) = self.free.remove(&(offset + len)) {
            merged += after_len;
        }
        self.free.insert(start, merged);
        self.free_bytes += len;
    }
}

impl Drop for Region {
    fn drop(&mut self) {
        // SAFETY: `exec` and `size` are this region's own mapping, and no
        // `ArenaCode` points into it: a region is dropped only with no live
        // slot.
        unsafe { sys::munmap(self.exec.as_ptr(), self.size) };
    }
}

#[derive(Default)]
struct Inner {
    regions: Vec<Option<Region>>,
    /// The region fresh slots come from.
    current: Option<usize>,
    census: ArenaCensus,
}

// SAFETY: a region's pointer is to its own shared mapping, which is never
// written through and lives until the region drops; all bookkeeping is
// behind the arena's mutex.
unsafe impl Send for Inner {}

impl Inner {
    fn region(&mut self, id: usize) -> Option<&mut Region> {
        self.regions.get_mut(id)?.as_mut()
    }

    fn allocate(&mut self, need: usize) -> Result<(usize, usize), ArenaError> {
        if let Some(id) = self.current
            && let Some(offset) = self.region(id).and_then(|region| region.take_fresh(need))
        {
            return Ok((id, offset));
        }
        for (id, region) in self.regions.iter_mut().enumerate() {
            if let Some(offset) = region.as_mut().and_then(|region| region.take_freed(need)) {
                return Ok((id, offset));
            }
        }
        for (id, region) in self.regions.iter_mut().enumerate() {
            if let Some(offset) = region.as_mut().and_then(|region| region.take_fresh(need)) {
                self.current = Some(id);
                return Ok((id, offset));
            }
        }
        let size = need
            .checked_next_multiple_of(REGION_GRAIN)
            .ok_or(ArenaError::Size)?
            .max(REGION_BYTES);
        let mut region = Region::new(size).ok_or(ArenaError::Allocate)?;
        let offset = region.take_fresh(need).ok_or(ArenaError::Size)?;
        let id = match self.regions.iter().position(Option::is_none) {
            Some(id) => id,
            None => {
                self.regions.push(None);
                self.regions.len() - 1
            }
        };
        self.regions[id] = Some(region);
        self.current = Some(id);
        self.census.regions += 1;
        self.census.regions_created += 1;
        self.census.mapped_bytes += size;
        self.census.peak_mapped_bytes = self.census.peak_mapped_bytes.max(self.census.mapped_bytes);
        Ok((id, offset))
    }

    fn release(&mut self, id: usize, offset: usize, len: usize) {
        let another_is_empty = self
            .regions
            .iter()
            .enumerate()
            .any(|(other, region)| other != id && region.as_ref().is_some_and(|r| r.live == 0));
        let Some(region) = self.region(id) else {
            return;
        };
        region.live -= 1;
        if region.live > 0 {
            region.give_back(offset, len);
            return;
        }
        region.bump = 0;
        region.free.clear();
        region.free_bytes = 0;
        // Keep one ordinary empty region; hand every other one back.
        if another_is_empty || region.size != REGION_BYTES {
            let size = region.size;
            self.regions[id] = None;
            if self.current == Some(id) {
                self.current = None;
            }
            self.census.regions -= 1;
            self.census.regions_released += 1;
            self.census.mapped_bytes -= size;
        }
    }
}

/// A soft CPU's executable memory for translated blocks. Cloning shares the
/// arena.
#[derive(Clone, Default)]
pub struct CodeArena {
    inner: Arc<Mutex<Inner>>,
}

fn bookkeeping(inner: &Mutex<Inner>) -> MutexGuard<'_, Inner> {
    // The bookkeeping is updated only after each step that can fail, so a
    // panic elsewhere while the lock was held leaves it consistent.
    inner.lock().unwrap_or_else(PoisonError::into_inner)
}

impl CodeArena {
    /// An empty arena. It maps nothing until the first block is published.
    pub fn new() -> Self {
        Self::default()
    }

    /// Publish `bytes` and return the block's owner. Its
    /// [`entry`](ArenaCode::entry) is executable and stays unchanged until
    /// the owner drops. On an error no slot is taken.
    pub fn publish(&self, bytes: &[u8]) -> Result<ArenaCode, ArenaError> {
        if bytes.is_empty() || bytes.len() > MAX_BLOCK_BYTES {
            return Err(ArenaError::Size);
        }
        let slot = bytes.len().next_multiple_of(SLOT_QUANTUM);
        let mut inner = bookkeeping(&self.inner);
        let (region_id, offset) = inner.allocate(slot)?;
        let entry = inner.region(region_id).and_then(|region| {
            backing::put(&region.backing, bytes, offset)?;
            // SAFETY: the slot lies inside the region's mapping.
            let entry = unsafe { region.exec.add(offset) };
            publish_instructions(entry.as_ptr(), bytes.len()).ok()?;
            Some(entry)
        });
        let Some(entry) = entry else {
            inner.release(region_id, offset, slot);
            return Err(ArenaError::Publish);
        };
        inner.census.live_blocks += 1;
        inner.census.live_bytes += slot;
        Ok(ArenaCode {
            arena: Arc::clone(&self.inner),
            region: region_id,
            offset,
            slot,
            entry,
        })
    }

    pub fn census(&self) -> ArenaCensus {
        bookkeeping(&self.inner).census
    }

    /// The `[start, end)` host address range of every mapped region.
    pub fn region_spans(&self) -> Vec<(usize, usize)> {
        bookkeeping(&self.inner)
            .regions
            .iter()
            .flatten()
            .map(|region| {
                let start = region.exec.as_ptr() as usize;
                (start, start + region.size)
            })
            .collect()
    }
}

/// One published block: the owner of its slot. Dropping it returns the slot
/// to the arena, so nothing may run the block afterwards.
///
/// Only [`CodeArena::publish`] makes one, and it cannot be duplicated: a
/// second owner could free a slot that is still running.
/// ```compile_fail,E0451
/// fn forge(code: carrick_host_jit::ArenaCode, arena: carrick_host_jit::CodeArena) {
///     let _ = carrick_host_jit::ArenaCode { entry: std::ptr::NonNull::dangling(), ..code };
/// }
/// ```
/// ```compile_fail,E0308
/// fn duplicate(code: &carrick_host_jit::ArenaCode) {
///     let _: carrick_host_jit::ArenaCode = code.clone();
/// }
/// ```
pub struct ArenaCode {
    arena: Arc<Mutex<Inner>>,
    region: usize,
    offset: usize,
    slot: usize,
    entry: NonNull<u8>,
}

// SAFETY: the block's bytes are immutable for the owner's life and the
// bookkeeping it reaches on drop is behind the arena's mutex.
unsafe impl Send for ArenaCode {}
// SAFETY: as above; a shared reference only reads the entry address and size.
unsafe impl Sync for ArenaCode {}

impl ArenaCode {
    /// The block's executable host address.
    pub fn entry(&self) -> u64 {
        self.entry.as_ptr() as u64
    }

    /// Bytes of the arena this block holds: its length rounded up to
    /// [`SLOT_QUANTUM`]. This is its residency footprint.
    pub fn slot_bytes(&self) -> usize {
        self.slot
    }
}

impl Drop for ArenaCode {
    fn drop(&mut self) {
        let mut inner = bookkeeping(&self.arena);
        inner.census.live_blocks -= 1;
        inner.census.live_bytes -= self.slot;
        inner.release(self.region, self.offset, self.slot);
    }
}

/// The host leaf: anonymous shared memory that can be mapped executable and
/// written through its descriptor.
#[cfg(any(target_os = "linux", target_os = "android", target_os = "freebsd"))]
mod backing {
    use crate::sys;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::ptr::NonNull;

    #[cfg(test)]
    thread_local! {
        pub(crate) static FAIL_WRITE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
        pub(crate) static FAIL_CREATE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    pub(super) fn create(size: usize) -> Option<OwnedFd> {
        #[cfg(test)]
        if FAIL_CREATE.with(std::cell::Cell::get) {
            return None;
        }
        let name = c"carrick-jit";
        // Linux 6.3 added MFD_EXEC and the vm.memfd_noexec sysctl, under
        // which a memfd created without the flag cannot be mapped
        // executable. Older kernels refuse the flag with EINVAL.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let fd = {
            const MFD_EXEC: libc::c_uint = 0x10;
            // SAFETY: a valid NUL-terminated name and flags.
            let fd = unsafe { libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC | MFD_EXEC) };
            if fd < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINVAL) {
                // SAFETY: as above.
                unsafe { libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC) }
            } else {
                fd
            }
        };
        #[cfg(target_os = "freebsd")]
        // SAFETY: a valid NUL-terminated name and flags.
        let fd = unsafe { libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC) };
        if fd < 0 {
            return None;
        }
        // SAFETY: `fd` is a descriptor this call just created and owns.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        let len = libc::off_t::try_from(size).ok()?;
        // SAFETY: `fd` is a live descriptor.
        (unsafe { libc::ftruncate(fd.as_raw_fd(), len) } == 0).then_some(fd)
    }

    /// The region's only mapping: shared, readable and executable, never
    /// writable.
    pub(super) fn map_executable(backing: &OwnedFd, size: usize) -> Option<NonNull<u8>> {
        // SAFETY: a new shared mapping of this arena's own descriptor at a
        // kernel-chosen address.
        unsafe {
            sys::mmap(
                size,
                libc::PROT_READ | libc::PROT_EXEC,
                libc::MAP_SHARED,
                backing.as_raw_fd(),
            )
        }
    }

    pub(super) fn put(backing: &OwnedFd, bytes: &[u8], offset: usize) -> Option<()> {
        #[cfg(test)]
        if FAIL_WRITE.with(std::cell::Cell::get) {
            return None;
        }
        let mut done = 0;
        while done < bytes.len() {
            let at = libc::off_t::try_from(offset + done).ok()?;
            let rest = &bytes[done..];
            // SAFETY: `rest` is a live buffer of `rest.len()` bytes.
            let wrote =
                unsafe { libc::pwrite(backing.as_raw_fd(), rest.as_ptr().cast(), rest.len(), at) };
            match usize::try_from(wrote) {
                Ok(0) => return None,
                Ok(wrote) => done += wrote,
                Err(_)
                    if std::io::Error::last_os_error().kind()
                        == std::io::ErrorKind::Interrupted => {}
                Err(_) => return None,
            }
        }
        Some(())
    }
}

/// No other host has an anonymous executable shared memory object here
/// (macOS arm64 has no instruction publication either, see `publish.rs`):
/// the arena refuses every region.
#[cfg(not(any(target_os = "linux", target_os = "android", target_os = "freebsd")))]
mod backing {
    use std::os::fd::OwnedFd;
    use std::ptr::NonNull;

    pub(super) fn create(_size: usize) -> Option<OwnedFd> {
        None
    }

    pub(super) fn map_executable(_backing: &OwnedFd, _size: usize) -> Option<NonNull<u8>> {
        None
    }

    pub(super) fn put(_backing: &OwnedFd, _bytes: &[u8], _offset: usize) -> Option<()> {
        None
    }
}

#[cfg(all(test, any(target_os = "linux", target_os = "android")))]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    /// A host function returning `value`: the arena's blocks are run, not
    /// only read back.
    fn returning(value: u16) -> Vec<u8> {
        if cfg!(target_arch = "x86_64") {
            // mov eax, imm32; ret
            let mut code = vec![0xb8];
            code.extend_from_slice(&u32::from(value).to_le_bytes());
            code.push(0xc3);
            code
        } else {
            // MOVZ W0, #imm16 (C6.2.193); RET (C6.2.219).
            let mut code = (0x5280_0000u32 | (u32::from(value) << 5))
                .to_le_bytes()
                .to_vec();
            code.extend_from_slice(&0xd65f_03c0u32.to_le_bytes());
            code
        }
    }

    fn call(code: &ArenaCode) -> u32 {
        // SAFETY: `code` is a live published C function taking no arguments
        // and returning a 32-bit value; its owner outlives the call.
        let f =
            unsafe { std::mem::transmute::<usize, extern "C" fn() -> u32>(code.entry() as usize) };
        f()
    }

    /// The backing object of each of `arena`'s regions, by inode: what names
    /// a region in the host's table whatever address it is mapped at. An
    /// address does not: a region unmapped here can have its range taken by
    /// another test's region at once.
    fn region_objects(arena: &CodeArena) -> Vec<u64> {
        use std::os::fd::AsRawFd;
        bookkeeping(&arena.inner)
            .regions
            .iter()
            .flatten()
            .map(|region| {
                // SAFETY: an all-zero `stat` is a valid value to overwrite.
                let mut stat: libc::stat = unsafe { std::mem::zeroed() };
                // SAFETY: a live descriptor and a writable `stat`.
                assert_eq!(
                    unsafe { libc::fstat(region.backing.as_raw_fd(), &mut stat) },
                    0
                );
                stat.st_ino
            })
            .collect()
    }

    /// The inode of every arena backing object mapped in this process.
    fn mapped_objects() -> Vec<u64> {
        std::fs::read_to_string("/proc/self/maps")
            .unwrap()
            .lines()
            .filter(|line| line.contains("memfd:carrick-jit"))
            .map(|line| line.split_whitespace().nth(4).unwrap().parse().unwrap())
            .collect()
    }

    /// `(start, end, perms)` of every mapping of an arena backing object in
    /// this process, from the host's own table.
    fn arena_mappings() -> Vec<(usize, usize, String)> {
        std::fs::read_to_string("/proc/self/maps")
            .unwrap()
            .lines()
            .filter(|line| line.contains("memfd:carrick-jit"))
            .map(|line| {
                let mut fields = line.split_whitespace();
                let (start, end) = fields.next().unwrap().split_once('-').unwrap();
                (
                    usize::from_str_radix(start, 16).unwrap(),
                    usize::from_str_radix(end, 16).unwrap(),
                    fields.next().unwrap().to_string(),
                )
            })
            .collect()
    }

    /// W^X, read from the host: every mapping of a region is `r-x`, shared,
    /// and there is exactly one per region (no writable alias), before and
    /// after blocks are published, replaced and run. No call changed a
    /// protection.
    #[test]
    fn a_region_is_never_mapped_writable() {
        let arena = CodeArena::new();
        let before = crate::mapping_calls();
        let first = arena.publish(&returning(0x1234)).unwrap();
        assert_eq!(call(&first), 0x1234);
        let spans = arena.region_spans();
        assert_eq!(spans.len(), 1);
        let ours = |maps: Vec<(usize, usize, String)>| -> Vec<_> {
            maps.into_iter()
                .filter(|&(start, end, _)| start < spans[0].1 && end > spans[0].0)
                .collect()
        };
        assert_eq!(
            ours(arena_mappings()),
            [(spans[0].0, spans[0].1, "r-xs".to_string())]
        );
        // Every mapping of any arena object in the process, this one's
        // included: none is writable.
        assert!(
            arena_mappings().iter().all(|(_, _, perms)| perms == "r-xs"),
            "{:?}",
            arena_mappings()
        );
        drop(first);
        let second = arena.publish(&returning(0xbeef)).unwrap();
        assert_eq!(call(&second), 0xbeef);
        assert_eq!(
            ours(arena_mappings()),
            [(spans[0].0, spans[0].1, "r-xs".to_string())]
        );
        let calls = crate::mapping_calls().since(before);
        assert_eq!((calls.mmap, calls.mprotect, calls.munmap), (1, 0, 0));
    }

    /// A dropped block's slot is reused at once, and the new owner's entry
    /// runs the new bytes, never the old block's.
    #[test]
    fn a_reused_slot_runs_the_new_block() {
        let arena = CodeArena::new();
        let keep = arena.publish(&returning(1)).unwrap();
        let old = arena.publish(&returning(0x1111)).unwrap();
        let old_entry = old.entry();
        assert_eq!(call(&old), 0x1111);
        drop(old);
        let new = arena.publish(&returning(0x2222)).unwrap();
        assert_eq!(new.entry(), old_entry);
        assert_eq!(call(&new), 0x2222);
        assert_eq!(call(&keep), 1);
        assert_eq!(new.entry() - keep.entry(), SLOT_QUANTUM as u64);
    }

    /// Freed neighbours merge: in a full region, two adjacent one-quantum
    /// slots serve one two-quantum block (no second region is mapped), below
    /// a block that stays live and unchanged.
    #[test]
    fn freed_neighbours_merge_under_a_live_block() {
        let arena = CodeArena::new();
        let a = arena.publish(&returning(0xa)).unwrap();
        let b = arena.publish(&returning(0xb)).unwrap();
        let c = arena.publish(&returning(0xc)).unwrap();
        // Fill the rest of the region: only freed slots can serve what follows.
        let filler = arena
            .publish(&vec![0xc3u8; REGION_BYTES - 3 * SLOT_QUANTUM])
            .unwrap();
        let base = a.entry();
        drop(b);
        drop(a);
        let mut wide = returning(0xd);
        wide.resize(SLOT_QUANTUM + 1, 0);
        let d = arena.publish(&wide).unwrap();
        assert_eq!(d.slot_bytes(), 2 * SLOT_QUANTUM);
        assert_eq!(d.entry(), base);
        assert_eq!((call(&d), call(&c)), (0xd, 0xc));
        let census = arena.census();
        assert_eq!(
            (census.live_blocks, census.live_bytes, census.regions),
            (3, REGION_BYTES, 1)
        );
        drop(filler);
    }

    /// Eviction returns memory: three regions' worth of blocks, dropped,
    /// leave one empty region mapped; the other two are unmapped (gone from
    /// the host's table) with one `munmap` each. An oversized block's own
    /// region goes back when the block does.
    #[test]
    fn empty_regions_are_unmapped() {
        let arena = CodeArena::new();
        let block = vec![0xc3u8; 64 << 10];
        let per_region = REGION_BYTES / block.len();
        let before = crate::mapping_calls();
        let mut blocks: Vec<_> = (0..3 * per_region)
            .map(|_| arena.publish(&block).unwrap())
            .collect();
        let full = arena.census();
        assert_eq!(
            (full.regions, full.mapped_bytes, full.live_bytes),
            (3, 3 * REGION_BYTES, 3 * REGION_BYTES)
        );
        let objects = region_objects(&arena);
        assert_eq!(objects.len(), 3);
        // One region's blocks go: with no other empty region, it is kept.
        blocks.drain(..per_region);
        assert_eq!(arena.census().regions, 3);
        blocks.clear();
        let after = arena.census();
        assert_eq!(
            (
                after.regions,
                after.mapped_bytes,
                after.live_bytes,
                after.live_blocks
            ),
            (1, REGION_BYTES, 0, 0)
        );
        assert_eq!((after.regions_created, after.regions_released), (3, 2));
        assert_eq!(after.peak_mapped_bytes, 3 * REGION_BYTES);
        let mapped = mapped_objects();
        let still: Vec<_> = objects
            .iter()
            .filter(|object| mapped.contains(object))
            .collect();
        assert_eq!(still.len(), 1, "{still:?}");
        let calls = crate::mapping_calls().since(before);
        assert_eq!((calls.mmap, calls.mprotect, calls.munmap), (3, 0, 2));

        let huge = arena.publish(&vec![0xc3u8; REGION_BYTES + 1]).unwrap();
        assert_eq!(arena.census().mapped_bytes, 2 * REGION_BYTES + REGION_GRAIN);
        drop(huge);
        assert_eq!(arena.census().mapped_bytes, REGION_BYTES);
        // The last handle unmaps the kept region too.
        let last = region_objects(&arena);
        assert_eq!(last.len(), 1);
        drop(arena);
        assert!(!mapped_objects().contains(&last[0]));
    }

    /// A block keeps its region mapped after every `CodeArena` handle is
    /// gone, and still runs.
    #[test]
    fn a_block_outlives_the_arena_handle() {
        let arena = CodeArena::new();
        let code = arena.publish(&returning(0x77)).unwrap();
        drop(arena);
        assert_eq!(call(&code), 0x77);
    }

    /// Refusals leave the arena as it was: a bad size, a host that refuses a
    /// region, and a write that fails (its slot goes back and is the next
    /// one handed out).
    #[test]
    fn refusals_leave_the_arena_unchanged() {
        let arena = CodeArena::new();
        assert_eq!(arena.publish(&[]).err(), Some(ArenaError::Size));
        assert_eq!(arena.census(), ArenaCensus::default());
        backing::FAIL_CREATE.with(|fail| fail.set(true));
        let refused = arena.publish(&returning(1)).err();
        backing::FAIL_CREATE.with(|fail| fail.set(false));
        assert_eq!(refused, Some(ArenaError::Allocate));
        assert_eq!(arena.census(), ArenaCensus::default());

        // A first block whose write fails: the region mapped for it stays as
        // the one empty region, and holds nothing.
        backing::FAIL_WRITE.with(|fail| fail.set(true));
        let refused = arena.publish(&returning(0x50)).err();
        backing::FAIL_WRITE.with(|fail| fail.set(false));
        assert_eq!(refused, Some(ArenaError::Publish));
        let empty = arena.census();
        assert_eq!(
            (
                empty.regions,
                empty.mapped_bytes,
                empty.live_blocks,
                empty.live_bytes
            ),
            (1, REGION_BYTES, 0, 0)
        );

        let live = arena.publish(&returning(0x51)).unwrap();
        assert_eq!(live.entry() as usize, arena.region_spans()[0].0);
        let census = arena.census();
        assert_eq!(census.regions_created, 1);
        backing::FAIL_WRITE.with(|fail| fail.set(true));
        let refused = arena.publish(&returning(0x52)).err();
        backing::FAIL_WRITE.with(|fail| fail.set(false));
        assert_eq!(refused, Some(ArenaError::Publish));
        assert_eq!(arena.census(), census);
        assert_eq!(call(&live), 0x51);
        let next = arena.publish(&returning(0x53)).unwrap();
        assert_eq!(next.entry() - live.entry(), SLOT_QUANTUM as u64);
        assert_eq!((call(&next), call(&live)), (0x53, 0x51));
    }
}
