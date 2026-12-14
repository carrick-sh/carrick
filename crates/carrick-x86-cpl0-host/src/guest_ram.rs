//! Machine-neutral host-backed guest RAM.
use std::sync::{Arc, RwLock};

use carrick_hal::OsError;
#[cfg(target_arch = "aarch64")]
use carrick_mem::memory::LINUX_NULL_GUARD_END;
use carrick_mem::protections::MemoryProtections;

/// Guest-physical address the EL1 vector stores to on an EL0 `svc`.
pub const SENTINEL_GPA: u64 = 0x50_0000_0000; // 320 GiB

/// Guest-physical address the EL1 vector stores to on an EL0 *fault*.
pub const FAULT_SENTINEL_GPA: u64 = 0x51_0000_0000; // 324 GiB

/// Guest-physical address the EL1 stage-1 MAINTENANCE trampoline stores to once
/// it has flushed the stage-1 TLB.
pub const MAINT_SENTINEL_GPA: u64 = 0x52_0000_0000; // 328 GiB

/// Whether the host `mmap` backing a guest-physical window is shared across
/// `fork(2)` (`MAP_SHARED`) or copy-on-write snapshotted (`MAP_PRIVATE`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowKind {
    Private,
    Shared,
}

const PAGE_BYTES: usize = 4096;

/// The host alignment of a window's mapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostPlacement {
    /// Any 4 KiB-aligned host address.
    Page,
    /// A 2 MiB-aligned host address. The host's own transparent huge page
    /// policy decides whether a large page backs it: no advice is given, so
    /// a window never costs more host memory than the same touches would
    /// cost a native process on that host (#3143).
    LargePage,
}

impl HostPlacement {
    /// The bytes of one large host page (x86 2 MiB).
    pub const LARGE_PAGE_BYTES: u64 = 2 << 20;

    fn align(self) -> usize {
        match self {
            Self::Page => PAGE_BYTES,
            Self::LargePage => Self::LARGE_PAGE_BYTES as usize,
        }
    }
}

/// A `Send` descriptor of one host-backed guest window, used to hand a
/// `clone(CLONE_THREAD)` sibling a view of the SAME backing across host threads.
#[derive(Debug, Clone, Copy)]
pub struct WindowDesc {
    base: u64,
    host: usize,
    len: usize,
    kind: WindowKind,
    /// Alias windows: the hardware-slot GPA (differs from `base`). `None` for ordinary
    /// identity windows.
    slot_gpa: Option<u64>,
}

#[derive(Clone)]
pub struct SharedWindows(Arc<RwLock<Vec<WindowDesc>>>);

/// Multi-window host-backed guest RAM.
pub struct GuestRam {
    windows: Arc<RwLock<Vec<WindowDesc>>>,
    protections: Arc<MemoryProtections>,
    owns_windows: bool,
}

impl Drop for GuestRam {
    fn drop(&mut self) {
        if !self.owns_windows {
            return;
        }
        let mut windows = self.windows.write().unwrap_or_else(|e| e.into_inner());
        for w in windows.iter() {
            unsafe {
                libc::munmap((w.host as *mut u8).cast::<libc::c_void>(), w.len);
            }
        }
        windows.clear();
    }
}

impl GuestRam {
    pub fn new() -> Self {
        Self {
            windows: Arc::new(RwLock::new(Vec::new())),
            protections: Arc::new(MemoryProtections::default()),
            owns_windows: true,
        }
    }

    pub fn shared_protections(&self) -> Arc<MemoryProtections> {
        Arc::clone(&self.protections)
    }

    #[cfg(target_arch = "aarch64")]
    pub fn protections_ref(&self) -> &MemoryProtections {
        &self.protections
    }

    #[cfg(target_arch = "aarch64")]
    pub fn range_no_access(&self, gpa: u64, len: usize) -> bool {
        self.protections.range_no_access(gpa, len)
    }

    #[cfg(target_arch = "aarch64")]
    pub fn set_no_access(&self, gpa: u64, len: usize, no_access: bool) {
        self.protections.set_no_access(gpa, len, no_access);
    }

    pub fn add_window(&mut self, base: u64, len: usize, kind: WindowKind) -> Result<(), OsError> {
        self.add_window_placed(base, len, kind, HostPlacement::Page)
    }

    /// Add a window whose host mapping has the given placement. A
    /// [`HostPlacement::LargePage`] window starts on a 2 MiB host boundary
    /// so where the host's transparent huge page policy backs it with large
    /// pages, a hypervisor that backs a 2 MiB-aligned guest-physical range
    /// with it can map the range with one large stage-2 entry instead of one
    /// entry per 4 KiB page.
    pub fn add_window_placed(
        &mut self,
        base: u64,
        len: usize,
        kind: WindowKind,
        placement: HostPlacement,
    ) -> Result<(), OsError> {
        if len == 0 {
            return Ok(());
        }
        let end = base
            .checked_add(len as u64)
            .ok_or_else(|| OsError::new(format!("guest_ram: window 0x{base:x}+{len} overflows")))?;
        if (base <= SENTINEL_GPA && SENTINEL_GPA < end)
            || (base <= FAULT_SENTINEL_GPA && FAULT_SENTINEL_GPA < end)
            || (base <= MAINT_SENTINEL_GPA && MAINT_SENTINEL_GPA < end)
        {
            return Err(OsError::new(format!(
                "guest_ram: window 0x{base:x}..0x{end:x} would back a sentinel gpa \
                 (syscall 0x{SENTINEL_GPA:x} / fault 0x{FAULT_SENTINEL_GPA:x} / \
                 maint 0x{MAINT_SENTINEL_GPA:x}); all must stay unmapped"
            )));
        }
        let mmap_flags = match kind {
            WindowKind::Private => libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE,
            WindowKind::Shared => libc::MAP_SHARED | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE,
        };
        let align = placement.align();
        // A large-page window over-maps by its alignment and trims both
        // ends, so the kept range starts on the boundary on every host.
        let span = len
            .checked_add(align - PAGE_BYTES)
            .ok_or_else(|| OsError::new(format!("guest_ram: window 0x{base:x}+{len} overflows")))?;
        let mapped = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                span,
                libc::PROT_READ | libc::PROT_WRITE,
                mmap_flags,
                -1,
                0,
            )
        };
        if mapped == libc::MAP_FAILED {
            return Err(OsError::new(format!(
                "guest_ram: guest RAM mmap failed for 0x{base:x}+{len}"
            )));
        }
        let start = mapped as usize;
        let host = start.next_multiple_of(align);
        let head = host - start;
        let tail = span - head - len;
        // SAFETY: both trims name parts of the mapping made just above that
        // lie outside the kept `host..host + len`; on a failed trim the
        // whole span this call mapped is released before the error returns.
        let trimmed = unsafe {
            (head == 0 || libc::munmap(mapped, head) == 0)
                && (tail == 0 || libc::munmap((host + len) as *mut libc::c_void, tail) == 0)
        };
        if !trimmed {
            let error = std::io::Error::last_os_error();
            // SAFETY: as above; unmapping an already-unmapped part is harmless.
            unsafe { libc::munmap(mapped, span) };
            return Err(OsError::new(format!(
                "guest_ram: trimming the aligned mapping for 0x{base:x}+{len}: {error}"
            )));
        }
        let host = host as *mut libc::c_void;
        self.windows
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .push(WindowDesc {
                base,
                host: host.cast::<u8>() as usize,
                len,
                kind,
                slot_gpa: None,
            });
        Ok(())
    }

    pub fn locate(&self, gpa: u64, len: usize) -> Option<(WindowDesc, usize)> {
        self.windows
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .find_map(|w| {
                let off = gpa.checked_sub(w.base)?;
                ((off as usize).checked_add(len)? <= w.len).then_some((*w, off as usize))
            })
    }

    #[cfg(target_arch = "aarch64")]
    pub fn safe_access_translated_raw(
        &self,
        va: u64,
        ipa: u64,
        len: usize,
    ) -> Result<*mut u8, carrick_guest_mem::region::GuestAccessError> {
        if len > 0 && va < LINUX_NULL_GUARD_END {
            return Err(carrick_guest_mem::region::GuestAccessError::OutOfBounds);
        }
        let windows = self.windows.read().unwrap_or_else(|e| e.into_inner());
        carrick_guest_mem::region::safe_guest_access_translated_in(
            |_g, _l| false,
            windows
                .iter()
                .map(|w| carrick_guest_mem::region::GuestMemoryRegion {
                    base: w.base,
                    len: w.len,
                    host_addr: w.host as *mut u8,
                }),
            va,
            ipa,
            len,
        )
    }

    pub fn write_gpa(&mut self, gpa: u64, data: &[u8]) -> Result<(), OsError> {
        let (host, off) = {
            let (w, off) = self.locate(gpa, data.len()).ok_or_else(|| {
                OsError::new(format!("guest_ram: write gpa 0x{gpa:x} out of guest RAM"))
            })?;
            (w.host, off)
        };
        unsafe {
            std::ptr::copy_nonoverlapping(data.as_ptr(), (host as *mut u8).add(off), data.len());
        }
        Ok(())
    }

    pub fn read(&self, gpa: u64, len: usize) -> Result<Vec<u8>, OsError> {
        let (w, off) = self.locate(gpa, len).ok_or_else(|| {
            OsError::new(format!(
                "guest_ram: read gpa 0x{gpa:x}+{len} out of guest RAM"
            ))
        })?;
        let mut out = vec![0u8; len];
        unsafe {
            std::ptr::copy_nonoverlapping((w.host as *mut u8).add(off), out.as_mut_ptr(), len);
        }
        Ok(out)
    }

    #[cfg(target_arch = "aarch64")]
    pub fn debug_access(&self, gpa: u64, len: usize) -> String {
        let located = self.locate(gpa, len).is_some();
        let no_access = self.range_no_access(gpa, len);
        let near: Vec<String> = self
            .protections
            .snapshot()
            .into_iter()
            .filter(|&(s, e)| {
                e > gpa.saturating_sub(0x100_0000) && s < gpa.saturating_add(0x100_0000)
            })
            .map(|(s, e)| format!("[0x{s:x}..0x{e:x})"))
            .collect();
        let windows = self.windows.read().unwrap_or_else(|e| e.into_inner());
        let mut wins: Vec<String> = windows
            .iter()
            .map(|w| {
                format!(
                    "[0x{:x}..0x{:x} {:?}{}]",
                    w.base,
                    w.base + w.len as u64,
                    w.kind,
                    w.slot_gpa
                        .map(|g| format!(" slot_gpa=0x{g:x}"))
                        .unwrap_or_default()
                )
            })
            .collect();
        wins.sort();
        format!(
            "gpa=0x{gpa:x} len={len} located={located} no_access={no_access} \
             no_access_ranges_near={} windows({})={}",
            if near.is_empty() {
                "(none)".to_string()
            } else {
                near.join(" ")
            },
            windows.len(),
            wins.join(" ")
        )
    }

    pub fn host_ptr(&self, gpa: u64, len: usize) -> Option<*mut u8> {
        let (w, off) = self.locate(gpa, len)?;
        Some(unsafe { (w.host as *mut u8).add(off) })
    }

    pub fn shared_futex_host_addr(&self, gpa: u64, len: usize) -> Option<usize> {
        let (w, off) = self.locate(gpa, len)?;
        if w.kind != WindowKind::Shared {
            return None;
        }
        Some(unsafe { (w.host as *mut u8).add(off) } as usize)
    }

    pub fn slot_windows(&self) -> Vec<(u64, *mut u8, usize)> {
        self.windows
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|w| (w.slot_gpa.unwrap_or(w.base), w.host as *mut u8, w.len))
            .collect()
    }

    pub fn shared_windows(&self) -> SharedWindows {
        SharedWindows(Arc::clone(&self.windows))
    }

    pub fn from_shared_windows(
        windows: SharedWindows,
        protections: Arc<MemoryProtections>,
    ) -> Self {
        Self {
            windows: windows.0,
            protections,
            owns_windows: false,
        }
    }

    pub fn window_kinds(&self) -> Vec<WindowKind> {
        self.windows
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|window| window.kind)
            .collect()
    }

    /// # Safety
    /// `host` must name a live mapping of at least `len` bytes whose ownership
    /// is transferred to this `GuestRam`.
    pub unsafe fn push_window(
        &mut self,
        base: u64,
        host: *mut u8,
        len: usize,
        kind: WindowKind,
        slot_gpa: Option<u64>,
    ) {
        self.windows
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .push(WindowDesc {
                base,
                host: host as usize,
                len,
                kind,
                slot_gpa,
            });
    }
}

impl Default for GuestRam {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_window_views_observe_late_insertions() {
        let mut parent = GuestRam::new();
        parent
            .add_window(0x1000, 0x1000, WindowKind::Private)
            .expect("initial window");
        let sibling =
            GuestRam::from_shared_windows(parent.shared_windows(), parent.shared_protections());

        assert!(sibling.host_ptr(0x1000, 1).is_some());

        parent
            .add_window(0x9000, 0x1000, WindowKind::Private)
            .expect("late window");
        assert!(
            sibling.host_ptr(0x9000, 1).is_some(),
            "sibling views must observe high-VA aliases added after clone"
        );
    }
}
