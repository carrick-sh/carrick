//! Guest memory, and the image files beside it.
use crate::{CreateError, Gpa, MapError};
use carrick_wire::{REACH, Racy, check, image, wrong};
use std::{
    fs::File,
    io,
    os::fd::AsRawFd,
    ptr::{NonNull, null_mut},
    sync::{OnceLock, RwLock},
};

/// Hosts can back this much with one large page, if it is aligned.
pub(crate) const BLOCK: usize = 2 << 20;
const _: () = check(
    BLOCK as u64 == image::BLOCK,
    "a packed image is whole blocks",
);
fn whole_blocks(n: u64) -> bool {
    n.is_multiple_of(BLOCK as u64)
}

/// Where every machine's RAM starts. The interrupt controllers are below.
pub const RAM_BASE: Gpa = Gpa(4 << 30);
/// The most RAM that leaves an address for one image. For `reach`, see [`Images::after`].
pub fn most_ram(reach: u64) -> u64 {
    const IMAGE: u64 = BLOCK as u64;
    let reach = if wrong!(MemoryOutOfReach) {
        reach
    } else {
        reach.min(REACH)
    };
    let most = reach.saturating_sub(RAM_BASE.0 + IMAGE);
    most.saturating_sub(most % IMAGE)
}

/// The whole of guest RAM: one mapping, aligned to 2 MiB, which a forked child doesn't inherit. It
/// never moves while this exists.
pub struct GuestRam {
    host: NonNull<u8>,
    base: Gpa,
    len: usize,
    listener: OnceLock<Listener>,
}
type Listener = Box<dyn Fn(Gpa, u64) + Send + Sync>;
// SAFETY: a plain mapping, which it owns. All access goes through `Racy`.
unsafe impl Send for GuestRam {}
// SAFETY: as above.
unsafe impl Sync for GuestRam {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OutsideRam;

impl GuestRam {
    /// Both must be whole 2 MiB blocks. The host only finds memory for what is touched.
    pub fn new(base: Gpa, len: u64) -> Result<GuestRam, CreateError> {
        let fits = base.0.checked_add(len).is_some();
        if len == 0 || !fits || !whole_blocks(base.0) || !whole_blocks(len) {
            let what =
                format!("a machine can't have {len} bytes of memory, only whole blocks of 2 MiB");
            return Err(CreateError::Host(io::Error::new(
                io::ErrorKind::InvalidInput,
                what,
            )));
        }
        let len = usize::try_from(len).map_err(|e| CreateError::Host(io::Error::other(e)))?;
        let host = reserve(len).map_err(CreateError::Host)?;
        let ram = GuestRam {
            host,
            base,
            len,
            listener: OnceLock::new(),
        };
        keep_from_children(&ram).map_err(CreateError::Host)?;
        Ok(ram)
    }
    /// For the hypervisor. Whoever hands it over keeps the `GuestRam` for as long.
    pub fn mapping(&self) -> (NonNull<u8>, u64) {
        (self.host, self.len as u64)
    }
    pub fn base(&self) -> Gpa {
        self.base
    }
    pub fn len(&self) -> u64 {
        self.len as u64
    }
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
    /// How many bytes of this mapping are currently resident in host RAM, counted by host pages.
    #[cfg(not(miri))]
    pub fn resident_bytes(&self) -> io::Result<u64> {
        self.resident_bytes_in(0..self.len as u64)
    }
    /// How many bytes of `range` (byte offsets from the start of this mapping, `range.start`
    /// host-page-aligned) are currently resident in host RAM, counted by host pages.
    #[cfg(not(miri))]
    pub fn resident_bytes_in(&self, range: std::ops::Range<u64>) -> io::Result<u64> {
        // SAFETY: `sysconf(_SC_PAGESIZE)` has no preconditions.
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        let page = usize::try_from(page)
            .ok()
            .filter(|&n| n > 0)
            .ok_or_else(|| io::Error::other("host page size is not positive"))?;
        let start = usize::try_from(range.start)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "range start overflow"))?;
        let end = usize::try_from(range.end)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "range end overflow"))?;
        if start > end || end > self.len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "resident range outside guest RAM",
            ));
        }
        if start.checked_rem(page) != Some(0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "resident range start is not host-page aligned",
            ));
        }
        let len = end
            .checked_sub(start)
            .ok_or_else(|| io::Error::other("range length underflow"))?;
        if len == 0 {
            return Ok(0);
        }
        let whole = len
            .checked_div(page)
            .ok_or_else(|| io::Error::other("host page size is zero"))?;
        let extra = usize::from(len.checked_rem(page).unwrap_or(0) != 0);
        let pages = whole
            .checked_add(extra)
            .ok_or_else(|| io::Error::other("page count overflow"))?;
        let mut flags = vec![0u8; pages];
        // SAFETY: `self.host` is 2 MiB-aligned and mapped for `self.len` bytes, `start` is
        // host-page aligned, `start + len <= self.len`, and `flags` has one byte per host page.
        let rc = unsafe {
            libc::mincore(
                self.host.as_ptr().add(start).cast(),
                len,
                flags.as_mut_ptr().cast(),
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        let resident = flags.iter().filter(|&&b| b & 1 != 0).count();
        (resident as u64)
            .checked_mul(page as u64)
            .ok_or_else(|| io::Error::other("resident byte count overflow"))
    }
    /// How many 2 MiB transparent huge pages currently stand behind this guest RAM mapping on
    /// Linux (from `/proc/self/smaps` `AnonHugePages`), or `None` on hosts without `smaps` (#4821).
    #[cfg(not(miri))]
    pub fn huge_pages(&self) -> io::Result<Option<u64>> {
        #[cfg(target_os = "linux")]
        {
            let smaps = match std::fs::read_to_string("/proc/self/smaps") {
                Ok(text) => text,
                Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
                Err(err) => return Err(err),
            };
            let start = self.host.addr().get();
            let end = start.saturating_add(self.len);
            Ok(Some(anon_huge_pages_in(&smaps, start, end)))
        }
        #[cfg(not(target_os = "linux"))]
        {
            Ok(None)
        }
    }
    /// One check, and the answer can't go stale.
    pub fn bytes(&self, at: Gpa, len: u64) -> Result<Racy<'_>, OutsideRam> {
        let size = |n: u64| usize::try_from(n).map_err(|_| OutsideRam);
        let skip = size(at.0.checked_sub(self.base.0).ok_or(OutsideRam)?)?;
        let left = self.len.checked_sub(skip).ok_or(OutsideRam)?;
        let len = size(len)?;
        if len > left {
            return Err(OutsideRam);
        }
        // SAFETY: inside the mapping, which lives as long as `self`. Nothing makes a reference to
        // its bytes.
        Ok(unsafe { Racy::new(self.host.add(skip), len) })
    }
    /// `listener` hears from now on where the host has written: on the thread that wrote, once the bytes are there. A
    /// soft CPU keeps translations of the guest's code, so it has to know. On hardware nobody listens. It doesn't hear
    /// of the slot table and the rings, because no code is ever there.
    ///
    /// - Call it before anybody writes, or it misses something.
    /// - Once the listener is back, a guest that does what its architecture asks for new code runs the new bytes. On
    ///   x86-64 nobody announces new code. So there no CPU finds an old translation any more, and each that was running
    ///   one has left it.
    ///   arm64 asks for `IC IVAU`, `DSB` and `ISB`, and until then a CPU may go on with old instructions, as a real one
    ///   may. Our kernel does that for each page before a program may run it. So the listener has to know which pages have
    ///   code, and for x86-64 what each CPU does. [`write`](GuestRam::write) returns then, and whoever waits for the
    ///   bytes goes on.
    /// - A CPU that rings the doorbell counts as out until [`Bell::ring`](crate::Bell::ring) is back. That runs on the
    ///   CPU's own thread, so whoever waits for this CPU there waits for ever.
    /// - Two may write at once, and then it runs on both threads.
    /// - It must not own this RAM. The RAM owns it, so neither would ever be freed.
    ///
    /// # Panics
    /// Panics if somebody listens already.
    pub fn listen(&self, listener: impl Fn(Gpa, u64) + Send + Sync + 'static) {
        let first = self.listener.set(Box::new(listener)).is_ok();
        let first = first || wrong!(ASecondOneHearsNothing);
        assert!(first, "somebody listens to this RAM already");
    }
    /// Puts these bytes there, one part behind the other, and does what [`wrote`](GuestRam::wrote) does. Says how many
    /// they were. If there isn't room for all of them, it writes none.
    pub fn write(&self, at: Gpa, parts: &[&[u8]]) -> Result<u64, OutsideRam> {
        let mut parts_len = parts.iter().map(|part| part.len());
        let len = parts_len.try_fold(0usize, |sum, len| sum.checked_add(len));
        let len = len.ok_or(OutsideRam)?;
        let place = self.bytes(at, len as u64)?;
        let mut end = 0usize;
        for part in parts {
            let there = place.part(end, part.len()).ok_or(OutsideRam)?;
            there.copy_from(part);
            end = end.checked_add(part.len()).ok_or(OutsideRam)?;
        }
        self.wrote(at, len as u64);
        Ok(len as u64)
    }
    /// For bytes that came in without [`write`](GuestRam::write). Call it before you tell anybody of them. When it
    /// returns, a soft CPU counts what was there before as old: see [`listen`](GuestRam::listen).
    ///
    /// Hold no lock that a CPU's thread may want, here or at `write`. The listener waits for the CPUs.
    pub fn wrote(&self, at: Gpa, len: u64) {
        debug_assert!(
            self.bytes(at, len).is_ok(),
            "wrote({at:?}, {len}) outside RAM ({:?}..+{})",
            self.base,
            self.len
        );
        if let Some(listener) = self.listener.get()
            && !wrong!(WroteTellsNobody)
        {
            listener(at, len);
        }
    }
}
impl Drop for GuestRam {
    fn drop(&mut self) {
        // SAFETY: the mapping made in `new`, and nobody can reach it any more.
        unsafe { give_back(self.host, self.len) }
    }
}

/// Miri knows no such mappings. For it, RAM is an allocation, and so is an image, with a copy of the file.
#[cfg(miri)]
mod in_miri {
    use super::BLOCK;
    use std::{
        alloc::{Layout, alloc_zeroed, dealloc},
        fs::File,
        io,
        os::unix::fs::FileExt,
        ptr::NonNull,
    };
    fn blocks(len: usize) -> io::Result<Layout> {
        Layout::from_size_align(len, BLOCK).map_err(io::Error::other)
    }
    pub fn reserve(len: usize) -> io::Result<NonNull<u8>> {
        // SAFETY: `len` isn't 0.
        let host = unsafe { alloc_zeroed(blocks(len)?) };
        NonNull::new(host).ok_or_else(|| io::ErrorKind::OutOfMemory.into())
    }
    pub fn map_file(file: &File, len: usize) -> io::Result<NonNull<u8>> {
        let mut bytes = vec![0; len];
        file.read_exact_at(&mut bytes, 0)?;
        let host = reserve(len)?;
        // SAFETY: both are `len` bytes long, and nobody else knows the new one yet.
        unsafe { host.copy_from_nonoverlapping(NonNull::from(&bytes[..]).cast(), len) }
        Ok(host)
    }
    /// # Safety
    /// `host` came from `reserve(len)` or `map_file(_, len)`, and nobody uses it again.
    pub unsafe fn give_back(host: NonNull<u8>, len: usize) {
        if let Ok(blocks) = blocks(len) {
            // SAFETY: the caller's promise.
            unsafe { dealloc(host.as_ptr(), blocks) }
        }
    }
    pub fn keep_from_children(_: &super::GuestRam) -> io::Result<()> {
        Ok(())
    }
}
#[cfg(miri)]
use in_miri::{give_back, keep_from_children, map_file, reserve};

/// # Safety
/// `host` came from `reserve(len)` or `map_file(_, len)`, and nobody uses it again.
#[cfg(not(miri))]
unsafe fn give_back(host: NonNull<u8>, len: usize) {
    // SAFETY: the caller's promise.
    unsafe { unmap(host.as_ptr(), len) }
}
/// `len` bytes of address space, aligned to a block and empty until touched.
#[cfg(not(miri))]
fn reserve(len: usize) -> io::Result<NonNull<u8>> {
    let whole = len.checked_add(BLOCK).ok_or(io::ErrorKind::OutOfMemory)?;
    let flags = libc::MAP_PRIVATE | libc::MAP_ANON | libc::MAP_NORESERVE;
    let start = map(whole, libc::PROT_READ | libc::PROT_WRITE, flags, -1)?;
    let before = start.align_offset(BLOCK);
    // `before` is less than a block.
    let after = BLOCK.saturating_sub(before);
    // SAFETY: gives back the ends of the mapping just made, and keeps the aligned middle.
    unsafe {
        let host = start.add(before);
        unmap(start.as_ptr(), before);
        unmap(host.add(len).as_ptr(), after);
        Ok(host)
    }
}
/// The first `len` bytes of the file, for reading only.
#[cfg(not(miri))]
fn map_file(file: &File, len: usize) -> io::Result<NonNull<u8>> {
    // Private, because HVF refuses memory that could never be written, and a shared mapping of
    // a read-only file is that on macOS (#4400). Nobody writes it, so it stays the host's one
    // copy of the file.
    let protection = if wrong!(AnImageTakesWrites) {
        libc::PROT_READ | libc::PROT_WRITE
    } else {
        libc::PROT_READ
    };
    map(len, protection, libc::MAP_PRIVATE, file.as_raw_fd())
}
#[cfg(not(miri))]
fn map(len: usize, protection: i32, flags: i32, file: i32) -> io::Result<NonNull<u8>> {
    // SAFETY: a new mapping, at an address the host chooses.
    let at = unsafe { libc::mmap(null_mut(), len, protection, flags, file, 0) };
    if at == libc::MAP_FAILED {
        return Err(io::Error::last_os_error());
    }
    NonNull::new(at.cast()).ok_or_else(|| io::ErrorKind::OutOfMemory.into())
}
/// # Safety
/// The range is part of a mapping that nobody uses again.
#[cfg(not(miri))]
unsafe fn unmap(at: *mut u8, len: usize) {
    if len != 0 {
        // SAFETY: the caller's promise.
        let done = unsafe { libc::munmap(at.cast(), len) };
        debug_assert_eq!(done, 0, "{}", io::Error::last_os_error());
    }
}

/// The embedder may fork. The child must not hold a copy of a running machine's memory.
#[cfg(all(target_os = "macos", not(miri)))]
fn keep_from_children(ram: &GuestRam) -> io::Result<()> {
    const VM_INHERIT_NONE: i32 = 2; // <mach/vm_inherit.h>
    // SAFETY: changes only what a child gets.
    match unsafe { libc::minherit(ram.host.as_ptr().cast(), ram.len, VM_INHERIT_NONE) } {
        0 => Ok(()),
        _ => Err(io::Error::last_os_error()),
    }
}
/// The embedder may fork. The child must not hold a copy of a running machine's memory.
#[cfg(all(target_os = "linux", not(miri)))]
fn keep_from_children(ram: &GuestRam) -> io::Result<()> {
    let advise = |what| {
        // SAFETY: neither piece of advice changes a byte.
        match unsafe { libc::madvise(ram.host.as_ptr().cast(), ram.len, what) } {
            0 => Ok(()),
            _ => Err(io::Error::last_os_error()),
        }
    };
    // Many hosts give large pages only on request. Without them, filling 2 MiB took 1.7 ms instead
    // of 0.22 (#4400).
    #[expect(
        clippy::let_underscore_must_use,
        reason = "a host that has none refuses, and works all the same"
    )]
    let _ = advise(libc::MADV_HUGEPAGE);
    advise(libc::MADV_DONTFORK)
}

/// A packed image, mapped read-only in this process and padded to 2 MiB.
///
/// Nobody may write or shorten the file while this exists. If the host itself reads a page that has
/// gone, Linux sends the embedder's process SIGBUS, and a library mustn't install a handler for it.
/// A Mac may do the same, or go on with the old bytes, as macOS 27.0.1 does. Nothing here can prevent
/// any of that, so the image store (`carrick-oci`) does: it packs into a file of its own, gives it its
/// name only when it is finished, and never opens it for writing again. Deleting one is harmless,
/// because the mapping keeps the bytes.
pub struct ImageFile {
    host: NonNull<u8>,
    len: usize,
}
// SAFETY: a read-only mapping, which it owns.
unsafe impl Send for ImageFile {}
// SAFETY: as above.
unsafe impl Sync for ImageFile {}
impl ImageFile {
    pub fn open(file: &File) -> Result<ImageFile, MapError> {
        let len = file.metadata().map_err(MapError::Host)?.len();
        if len == 0 || !whole_blocks(len) {
            return Err(MapError::NotWhole);
        }
        let len = usize::try_from(len).map_err(|e| MapError::Host(io::Error::other(e)))?;
        let host = map_file(file, len).map_err(MapError::Host)?;
        Ok(ImageFile { host, len })
    }
    /// For the hypervisor. Whoever hands it over keeps the `ImageFile` for as long.
    pub fn mapping(&self) -> (NonNull<u8>, u64) {
        (self.host, self.len as u64)
    }
}
impl Drop for ImageFile {
    fn drop(&mut self) {
        // SAFETY: the mapping made in `open`, and nobody can reach it any more.
        unsafe { give_back(self.host, self.len) }
    }
}

/// The mapped images. In the guest's physical memory they follow RAM, one behind the other.
pub struct Images {
    base: Gpa,
    room: u64,
    mapped: RwLock<Vec<ImageFile>>,
}
impl Images {
    /// They never get more room than this.
    pub const MOST: u64 = image::MOST;
    /// Ask this before reserving `ram` bytes. `reach` is the first guest address that this host's
    /// hardware can't form. A Mac may stop at 36 bits. Nothing goes behind [`REACH`].
    pub fn after(ram: u64, reach: u64) -> Result<Images, CreateError> {
        let base = RAM_BASE.0.saturating_add(ram);
        let end = if wrong!(ImagesOutOfReach) {
            reach
        } else {
            reach.min(REACH)
        };
        let left = end.saturating_sub(base).min(Images::MOST);
        const STEP: u64 = BLOCK as u64;
        let room = left.saturating_sub(left % STEP);
        if room == 0 {
            let most = most_ram(reach);
            return Err(CreateError::TooMuch { most });
        }
        Ok(Images {
            base: Gpa(base),
            room,
            mapped: RwLock::default(),
        })
    }
    pub fn base(&self) -> Gpa {
        self.base
    }
    pub fn room(&self) -> u64 {
        self.room
    }
    /// `map` tells the hypervisor. It learns where, and how many came before. From then on the
    /// image stays mapped here for as long as `self` lives.
    pub fn add(
        &self,
        image: ImageFile,
        map: impl FnOnce(Gpa, &ImageFile, usize) -> io::Result<()>,
    ) -> Result<Gpa, MapError> {
        let mut mapped = (self.mapped.write()).expect("a hypervisor call doesn't panic");
        let full = || MapError::NoRoom { most: self.room };
        let mut lens = mapped.iter().map(|image| image.len as u64);
        let used = lens.try_fold(0u64, |sum, len| sum.checked_add(len));
        let used = used.ok_or_else(full)?;
        let end = used.checked_add(image.len as u64);
        if end.is_none_or(|end| end > self.room) {
            return Err(full());
        }
        let at = Gpa(self.base.0.checked_add(used).ok_or_else(full)?);
        map(at, &image, mapped.len()).map_err(MapError::Host)?;
        mapped.push(image);
        Ok(at)
    }
    /// For a soft CPU, which has nobody else to look into the images for it. `None` unless all of it is in one image.
    pub fn bytes(&self, at: Gpa, len: u64) -> Option<&[u8]> {
        self.rest(at)?.get(..usize::try_from(len).ok()?)
    }
    /// The image that is there, from that byte to its end.
    pub fn rest(&self, at: Gpa) -> Option<&[u8]> {
        let mapped = (self.mapped.read()).expect("a hypervisor call doesn't panic");
        let mut skip = at.0.checked_sub(self.base.0)?;
        let first = if wrong!(OnlyTheFirstImage) {
            1
        } else {
            mapped.len()
        };
        for image in mapped.iter().take(first) {
            let size = image.len as u64;
            if skip < size {
                let skip = usize::try_from(skip).ok()?;
                let left = image.len.checked_sub(skip)?;
                #[expect(
                    clippy::disallowed_methods,
                    reason = "a file's mapping is bytes, and nothing else says how many"
                )]
                // SAFETY: inside the image. It stays mapped as long as `self`, and nobody writes it: this process can't,
                // and nobody else may (see `ImageFile`).
                return Some(unsafe {
                    std::slice::from_raw_parts(image.host.add(skip).as_ptr(), left)
                });
            }
            skip = skip.checked_sub(size)?;
        }
        None
    }
}

/// Counts 2 MiB transparent huge pages (`AnonHugePages`) across all VMAs in `/proc/self/smaps`
/// overlapping `[start, end)`.
#[cfg(any(all(target_os = "linux", not(miri)), test))]
fn anon_huge_pages_in(smaps: &str, start: usize, end: usize) -> u64 {
    let mut in_range = false;
    let mut kib = 0u64;
    for line in smaps.lines() {
        if let Some((addrs, _)) = line.split_once(' ')
            && let Some((lo, hi)) = addrs.split_once('-')
            && let (Ok(lo), Ok(hi)) = (usize::from_str_radix(lo, 16), usize::from_str_radix(hi, 16))
        {
            in_range = lo < end && hi > start;
        } else if in_range
            && let Some(rest) = line.strip_prefix("AnonHugePages:")
            && let Some(n) = rest
                .split_ascii_whitespace()
                .next()
                .and_then(|word| word.parse::<u64>().ok())
        {
            kib = kib.saturating_add(n);
        }
    }
    const { check(BLOCK == 2048 * 1024, "a block is 2048 KiB") };
    kib >> 11
}

#[cfg(test)]
mod tests {
    use super::anon_huge_pages_in;

    /// No mistake: pure parser for Linux `/proc/self/smaps` `AnonHugePages` counts.
    #[test]
    fn smaps_counts_only_guest_ram_vmas() {
        let smaps = "\
10000000-10400000 rw-p 00000000 00:00 0
Size:               4096 kB
AnonHugePages:      4096 kB
20000000-30000000 rw-p 00000000 00:00 0
Size:             262144 kB
AnonHugePages:     65536 kB
30000000-40000000 rw-p 00000000 00:00 0
Size:             262144 kB
AnonHugePages:     16384 kB
50000000-60000000 rw-p 00000000 00:00 0
AnonHugePages:     32768 kB
";
        assert_eq!(anon_huge_pages_in(smaps, 0x2000_0000, 0x4000_0000), 40);
        assert_eq!(anon_huge_pages_in(smaps, 0x7000_0000, 0x8000_0000), 0);
    }
}
