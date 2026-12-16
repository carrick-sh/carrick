//! Which shared descriptor table ([`crate::ipc::IpcFdCore`]) belongs to which
//! host file table: the map EL1 consults to serve a task's IPC descriptors.
//!
//! The key is the host's `FileTableId` that every task record already
//! carries ([`crate::LinuxTaskState::file_table`], `ThreadIdentity::file_table`),
//! so a thread EL1 switches in — possibly of another process — resolves its
//! own table with no extra per-switch publication. A file table with no
//! entry is not served (EL1 forwards): publication is the host's admission
//! of a complete descriptor namespace, withdrawal its revocation.
//!
//! Concurrency: one host or ring writer at a time (`writer` lock word), lock-free
//! EL1 readers. Each entry is a sequence lock: the writer makes `seq` odd,
//! writes the fields, then makes it even (Release); a reader that sees an
//! odd or changed `seq` treats the entry as absent (fail closed: forward).
//! A torn read cannot misroute a call either way: the returned
//! [`RawTableId`] is authenticated by the fd core (authority, index,
//! generation) on every use.

use crate::ipc::RawTableId;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

/// Map entries (open addressing).
pub const IPC_TABLE_MAP_ENTRIES: usize = 1024;
/// Probe length bound: lookups visit at most this many entries.
pub const IPC_TABLE_MAP_PROBES: usize = 16;
const EMPTY: u64 = 0;
const TOMBSTONE: u64 = u64::MAX;

#[repr(C, align(64))]
#[derive(Debug, Default)]
pub struct IpcTableMapEntry {
    seq: AtomicU64,
    file_table: AtomicU64,
    authority: AtomicU64,
    index: AtomicU64,
    generation: AtomicU64,
    retirement: AtomicU32,
}

#[repr(u32)]
#[derive(Clone, Copy, PartialEq)]
enum RetirementOwner {
    /// The published table is borrowed from a retained external binding.
    Binding = 0,
    /// The directory retains the table until its lifecycle owner takes it.
    Directory = 1,
}

pub const RETIREMENT_OWNER_OFFSET: u64 = core::mem::offset_of!(IpcTableMapEntry, retirement) as u64;
pub const RETIREMENT_PROTOCOL_VERSION: u64 = 1;

#[repr(C, align(64))]
#[derive(Debug)]
pub struct IpcTableMap {
    writer: AtomicU32,
    /// Nonzero once the carrier mapped the IPC window into stage-2: before
    /// that, touching the window would fault into the host, so EL1 checks
    /// this word (in always-mapped EL1 region memory) first.
    window: AtomicU32,
    _reserved: [u32; 14],
    entries: [IpcTableMapEntry; IPC_TABLE_MAP_ENTRIES],
}

/// Why a publication was refused (nothing changed).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IpcTableMapError {
    /// File table id 0 and `u64::MAX` are reserved.
    InvalidKey,
    /// No free entry within the probe bound: the table stays unpublished
    /// (its calls forward), never misrouted.
    Full,
    /// A live binding already retains this identity; replacement would lose custody.
    Occupied,
}

fn home(file_table: u64) -> usize {
    (file_table.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 32) as usize % IPC_TABLE_MAP_ENTRIES
}

impl IpcTableMap {
    /// Host: the IPC window is mapped for EL1 (after stage-2 installation).
    pub fn publish_window(&self) {
        self.window.store(1, Ordering::Release);
    }

    /// Whether EL1 may touch the IPC window at all.
    pub fn window_published(&self) -> bool {
        self.window.load(Ordering::Acquire) != 0
    }

    fn probe(file_table: u64) -> impl Iterator<Item = usize> {
        let start = home(file_table);
        (0..IPC_TABLE_MAP_PROBES).map(move |i| (start + i) % IPC_TABLE_MAP_ENTRIES)
    }

    fn lock(&self) -> WriterGuard<'_> {
        while self
            .writer
            .compare_exchange_weak(0, 1, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        WriterGuard(&self.writer)
    }

    fn store(entry: &IpcTableMapEntry, file_table: u64, table: RawTableId, owner: RetirementOwner) {
        let seq = entry.seq.load(Ordering::Relaxed);
        entry.seq.store(seq.wrapping_add(1), Ordering::Relaxed);
        core::sync::atomic::fence(Ordering::Release);
        entry.authority.store(table.authority, Ordering::Relaxed);
        entry.index.store(table.index, Ordering::Relaxed);
        entry.generation.store(table.generation, Ordering::Relaxed);
        entry.retirement.store(owner as u32, Ordering::Relaxed);
        entry.file_table.store(file_table, Ordering::Relaxed);
        entry.seq.store(seq.wrapping_add(2), Ordering::Release);
    }

    /// Host: publish (or replace) `file_table`'s shared table.
    pub fn publish(&self, file_table: u64, table: RawTableId) -> Result<(), IpcTableMapError> {
        self.publish_with_owner(file_table, table, RetirementOwner::Binding)
    }

    /// Transfer an unpublished table to the directory's lifecycle custody.
    /// Refusal leaves ownership with the caller and cannot replace a binding.
    pub fn publish_owned(
        &self,
        file_table: u64,
        table: RawTableId,
    ) -> Result<(), IpcTableMapError> {
        self.publish_with_owner(file_table, table, RetirementOwner::Directory)
    }

    fn publish_with_owner(
        &self,
        file_table: u64,
        table: RawTableId,
        owner: RetirementOwner,
    ) -> Result<(), IpcTableMapError> {
        if file_table == EMPTY || file_table == TOMBSTONE {
            return Err(IpcTableMapError::InvalidKey);
        }
        let _writer = self.lock();
        let mut free = None;
        for i in Self::probe(file_table) {
            let key = self.entries[i].file_table.load(Ordering::Relaxed);
            if key == file_table {
                if owner == RetirementOwner::Directory
                    || self.entries[i].retirement.load(Ordering::Relaxed) != owner as u32
                {
                    return Err(IpcTableMapError::Occupied);
                }
                Self::store(&self.entries[i], file_table, table, owner);
                return Ok(());
            }
            if free.is_none() && (key == EMPTY || key == TOMBSTONE) {
                free = Some(i);
            }
            if key == EMPTY {
                break;
            }
        }
        let i = free.ok_or(IpcTableMapError::Full)?;
        Self::store(&self.entries[i], file_table, table, owner);
        Ok(())
    }

    /// Host: withdraw `file_table` (its calls forward from now on).
    pub fn withdraw(&self, file_table: u64) {
        let _ = self.withdraw_table(file_table);
    }

    /// Withdraw and transfer the exact table identity under the writer lock.
    /// Lifecycle callers must not use a lookup followed by withdrawal: a
    /// seqlock lookup may report transient absence during another publication.
    pub fn withdraw_table(&self, file_table: u64) -> Option<RawTableId> {
        self.withdraw_with_owner(file_table, RetirementOwner::Binding)
    }

    /// Consume only directory-owned custody. Borrowed host bindings keep
    /// their own retirement owner (including a native runtime's root).
    pub fn take_owned(&self, file_table: u64) -> Option<RawTableId> {
        self.withdraw_with_owner(file_table, RetirementOwner::Directory)
    }

    fn withdraw_with_owner(&self, file_table: u64, owner: RetirementOwner) -> Option<RawTableId> {
        if file_table == EMPTY || file_table == TOMBSTONE {
            return None;
        }
        let _writer = self.lock();
        for i in Self::probe(file_table) {
            let entry = &self.entries[i];
            let key = entry.file_table.load(Ordering::Relaxed);
            if key == file_table {
                if entry.retirement.load(Ordering::Relaxed) != owner as u32 {
                    return None;
                }
                let table = RawTableId {
                    authority: entry.authority.load(Ordering::Relaxed),
                    index: entry.index.load(Ordering::Relaxed),
                    generation: entry.generation.load(Ordering::Relaxed),
                };
                Self::store(entry, TOMBSTONE, RawTableId::default(), owner);
                return Some(table);
            }
            if key == EMPTY {
                return None;
            }
        }
        None
    }

    /// EL1 or host: the table published for `file_table`, if any. At most
    /// [`IPC_TABLE_MAP_PROBES`] entries are read.
    pub fn lookup(&self, file_table: u64) -> Option<RawTableId> {
        if file_table == EMPTY || file_table == TOMBSTONE {
            return None;
        }
        for i in Self::probe(file_table) {
            let entry = &self.entries[i];
            let seq = entry.seq.load(Ordering::Acquire);
            let key = entry.file_table.load(Ordering::Relaxed);
            let table = RawTableId {
                authority: entry.authority.load(Ordering::Relaxed),
                index: entry.index.load(Ordering::Relaxed),
                generation: entry.generation.load(Ordering::Relaxed),
            };
            core::sync::atomic::fence(Ordering::Acquire);
            if seq & 1 != 0 || entry.seq.load(Ordering::Relaxed) != seq {
                // Mid-update: absent now; the caller forwards.
                return None;
            }
            if key == file_table {
                return Some(table);
            }
            if key == EMPTY {
                return None;
            }
        }
        None
    }

    /// EL1 or host: the active directory-owned namespace for `file_table`.
    /// Unlike the ordinary fail-forward lookup, an unrelated in-progress
    /// directory update does not hide a later owned entry on the probe chain.
    /// The scan stays bounded: the owned entry is published before its native
    /// child can run and remains immutable until that same process retires it,
    /// so an unstable target entry means that custody is already changing.
    pub fn lookup_owned(&self, file_table: u64) -> Option<RawTableId> {
        self.lookup_retained(file_table, Some(RetirementOwner::Directory))
    }

    /// Resolve a namespace whose binding the running caller retains. The
    /// caller must exclude replacement/withdrawal of its own entry throughout
    /// the read (a retained host FileTable or the native process lifetime).
    /// Unrelated publishers may be preempted: skip their unstable entries in
    /// the same bounded scan used for directory-owned namespaces.
    pub fn lookup_retained_binding(&self, file_table: u64) -> Option<RawTableId> {
        self.lookup_retained(file_table, None)
    }

    fn lookup_retained(
        &self,
        file_table: u64,
        owner: Option<RetirementOwner>,
    ) -> Option<RawTableId> {
        if file_table == EMPTY || file_table == TOMBSTONE {
            return None;
        }
        for i in Self::probe(file_table) {
            let entry = &self.entries[i];
            let seq = entry.seq.load(Ordering::Acquire);
            if seq & 1 != 0 {
                continue;
            }
            let key = entry.file_table.load(Ordering::Relaxed);
            let table = RawTableId {
                authority: entry.authority.load(Ordering::Relaxed),
                index: entry.index.load(Ordering::Relaxed),
                generation: entry.generation.load(Ordering::Relaxed),
            };
            let retirement = entry.retirement.load(Ordering::Relaxed);
            core::sync::atomic::fence(Ordering::Acquire);
            if entry.seq.load(Ordering::Relaxed) != seq {
                continue;
            }
            if key == file_table {
                return owner
                    .is_none_or(|owner| retirement == owner as u32)
                    .then_some(table);
            }
            if key == EMPTY {
                return None;
            }
        }
        None
    }

    /// EL1 or host: authoritative lookup serialized against concurrent table
    /// publication/withdrawal so probe-chain updates cannot cause a transient
    /// miss during fork.
    pub fn lookup_authoritative(&self, file_table: u64) -> Option<RawTableId> {
        if file_table == EMPTY || file_table == TOMBSTONE {
            return None;
        }
        let _writer = self.lock();
        for i in Self::probe(file_table) {
            let entry = &self.entries[i];
            let key = entry.file_table.load(Ordering::Relaxed);
            if key == file_table {
                return Some(RawTableId {
                    authority: entry.authority.load(Ordering::Relaxed),
                    index: entry.index.load(Ordering::Relaxed),
                    generation: entry.generation.load(Ordering::Relaxed),
                });
            }
            if key == EMPTY {
                return None;
            }
        }
        None
    }
}

struct WriterGuard<'a>(&'a AtomicU32);
impl Drop for WriterGuard<'_> {
    fn drop(&mut self) {
        self.0.store(0, Ordering::Release);
    }
}

/// Owns a carrier's descriptor map storage for host publication lifetime.
/// Implementations return the same map for their complete lifetime.
pub trait IpcTableMapBacking: Send + Sync {
    fn table_map(&self) -> &IpcTableMap;
}

#[cfg(all(not(target_os = "none"), not(all(test, feature = "loom"))))]
impl carrick_guest_arch::host_shared_abi::HostSharedAbiLayout for IpcTableMapEntry {
    fn describe_host_shared_abi<
        S: carrick_guest_arch::host_shared_abi::HostSharedAbiSink + ?Sized,
    >(
        base_offset: u64,
        sink: &mut S,
    ) {
        let _exhaustive = |value: &Self| {
            let Self {
                seq: _,
                file_table: _,
                authority: _,
                index: _,
                generation: _,
                retirement: _,
            } = value;
        };
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.seq,
            base_offset + ::core::mem::offset_of!(Self, seq) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.file_table,
            base_offset + ::core::mem::offset_of!(Self, file_table) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.authority,
            base_offset + ::core::mem::offset_of!(Self, authority) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.index,
            base_offset + ::core::mem::offset_of!(Self, index) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.generation,
            base_offset + ::core::mem::offset_of!(Self, generation) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.retirement,
            base_offset + ::core::mem::offset_of!(Self, retirement) as u64,
            sink,
        );
    }
}

#[cfg(all(not(target_os = "none"), not(all(test, feature = "loom"))))]
impl carrick_guest_arch::host_shared_abi::HostSharedAbiLayout for IpcTableMap {
    fn describe_host_shared_abi<
        S: carrick_guest_arch::host_shared_abi::HostSharedAbiSink + ?Sized,
    >(
        base_offset: u64,
        sink: &mut S,
    ) {
        let _exhaustive = |value: &Self| {
            let Self {
                writer: _,
                window: _,
                entries: _,
                _reserved: _,
            } = value;
        };
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.writer,
            base_offset + ::core::mem::offset_of!(Self, writer) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.window,
            base_offset + ::core::mem::offset_of!(Self, window) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.entries,
            base_offset + ::core::mem::offset_of!(Self, entries) as u64,
            sink,
        );
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    extern crate std;
    use super::*;
    use carrick_test_support::{ZeroedBox, ZeroedPages};

    fn map() -> ZeroedBox<IpcTableMap> {
        // SAFETY: all-zero is the empty map.
        unsafe { ZeroedBox::new_zeroed() }
    }
    fn raw(n: u64) -> RawTableId {
        RawTableId {
            authority: 7,
            index: n,
            generation: n + 100,
        }
    }

    #[test]
    fn el1_ipc_table_map_publishes_replaces_and_withdraws() {
        let m = map();
        assert_eq!(m.lookup(5), None, "unpublished: fail closed");
        m.publish(5, raw(1)).unwrap();
        m.publish(6, raw(2)).unwrap();
        assert_eq!(m.lookup(5), Some(raw(1)));
        m.publish(5, raw(3)).unwrap();
        assert_eq!(m.lookup(5), Some(raw(3)), "fork/unshare republishes");
        assert_eq!(m.withdraw_table(5), Some(raw(3)));
        assert_eq!(m.withdraw_table(5), None, "custody transfers once");
        assert_eq!(m.lookup(5), None);
        assert_eq!(m.lookup(6), Some(raw(2)), "tombstones keep probing");
        assert_eq!(m.publish(0, raw(1)), Err(IpcTableMapError::InvalidKey));
        assert_eq!(m.lookup(0), None);
        assert_eq!(m.withdraw_table(0), None);
        assert_eq!(m.withdraw_table(u64::MAX), None);
    }

    #[test]
    fn directory_custody_cannot_replace_or_retire_a_borrowed_binding() {
        let m = map();
        m.publish(5, raw(1)).unwrap();
        assert_eq!(m.publish_owned(5, raw(2)), Err(IpcTableMapError::Occupied));
        assert_eq!(m.take_owned(5), None);
        assert_eq!(m.lookup(5), Some(raw(1)));
        m.publish_owned(6, raw(2)).unwrap();
        assert_eq!(m.publish(6, raw(3)), Err(IpcTableMapError::Occupied));
        assert_eq!(m.publish_owned(6, raw(3)), Err(IpcTableMapError::Occupied));
        m.withdraw(6);
        assert_eq!(m.lookup(6), Some(raw(2)));
        assert_eq!(m.take_owned(6), Some(raw(2)));
        assert_eq!(m.take_owned(6), None);
        assert_eq!(m.withdraw_table(5), Some(raw(1)));
        assert_eq!(m.take_owned(0), None);
        assert_eq!(m.take_owned(u64::MAX), None);
    }

    #[test]
    fn owned_lookup_does_not_spin_behind_unrelated_preempted_publication() {
        let m: &'static IpcTableMap = ZeroedBox::leak(map());
        let keys: std::vec::Vec<u64> = (1..u64::MAX)
            .filter(|key| home(*key) == home(1))
            .take(2)
            .collect();
        let blocker = keys[0];
        let child = keys[1];
        m.publish_owned(blocker, raw(1)).unwrap();
        m.publish_owned(child, raw(2)).unwrap();

        let blocker_index = home(blocker);
        m.entries[blocker_index].seq.fetch_add(1, Ordering::Release);
        let (sent, received) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            scope.spawn(move || sent.send(m.lookup_owned(child)).unwrap());
            let observed = received.recv_timeout(std::time::Duration::from_secs(5));
            m.entries[blocker_index].seq.fetch_add(1, Ordering::Release);
            assert_eq!(
                observed.expect("owned lookup spun behind an unrelated preempted writer"),
                Some(raw(2))
            );
        });
    }

    #[test]
    fn el1_ipc_table_map_bounds_probes_and_refuses_when_full() {
        let m = map();
        // Keys that all share one home slot.
        let keys: std::vec::Vec<u64> = (1..u64::MAX)
            .filter(|k| home(*k) == home(1))
            .take(IPC_TABLE_MAP_PROBES + 1)
            .collect();
        for (n, k) in keys[..IPC_TABLE_MAP_PROBES].iter().enumerate() {
            m.publish(*k, raw(n as u64)).unwrap();
        }
        let last = keys[IPC_TABLE_MAP_PROBES];
        assert_eq!(m.publish(last, raw(99)), Err(IpcTableMapError::Full));
        assert_eq!(m.lookup(last), None, "refused tables forward");
        for (n, k) in keys[..IPC_TABLE_MAP_PROBES].iter().enumerate() {
            assert_eq!(m.lookup(*k), Some(raw(n as u64)));
        }
    }

    #[test]
    fn el1_ipc_window_attach_fails_closed_until_published() {
        let m = map();
        assert!(
            !m.window_published(),
            "zeroed EL1 region: never touch the window"
        );
        m.publish_window();
        assert!(m.window_published());
        let dir_len = crate::ipc::IPC_DIRECTORY_BYTES;
        let pool_len = crate::EL1_IPC_POOL_SPAN as usize;
        let backing = ZeroedPages::new(dir_len);
        let dir = backing.as_ptr() as usize;
        let pool = 0x1000_0000_usize; // never dereferenced by these checks
        // SAFETY: only validation and a header read of zeroed memory.
        unsafe {
            assert!(crate::IpcWindow::new(dir, dir_len, pool, pool_len - 1).is_none());
            assert!(crate::IpcWindow::new(dir, dir_len - 1, pool, pool_len).is_none());
            assert!(crate::IpcWindow::new(0, dir_len, pool, pool_len).is_none());
            let window = crate::IpcWindow::new(dir, dir_len, pool, pool_len).unwrap();
            assert_eq!(
                window.attach().err(),
                Some(crate::ipc::IpcError::BadRegion),
                "an unpublished directory never attaches"
            );
        }
    }

    #[test]
    fn el1_ipc_table_map_readers_never_see_torn_entries() {
        let m: &'static IpcTableMap = ZeroedBox::leak(map());
        let stop = std::sync::atomic::AtomicBool::new(false);
        std::thread::scope(|s| {
            s.spawn(|| {
                for n in 0..20_000u64 {
                    m.publish(9, raw(n)).unwrap();
                }
                stop.store(true, Ordering::Release);
            });
            while !stop.load(Ordering::Acquire) {
                if let Some(t) = m.lookup(9) {
                    assert_eq!(t.generation, t.index + 100, "torn entry {t:?}");
                }
            }
        });
    }
}
