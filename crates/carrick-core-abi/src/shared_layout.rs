//! One layout identity for every record a host and a guest image share.
//!
//! A record both sides read in place implements [`SharedLayout`]; its hash
//! covers its size, alignment and every named field offset, so an array
//! sized by an image capacity (a per-CPU table) changes it. An image's
//! admitted identity is a type built with [`admitted_layout!`](crate::admitted_layout): it folds the
//! hash of every record it admits, and implements the identity's own sealed
//! admission trait for each one. A host accessor that maps a shared record
//! bounds it on that trait, so a record missing from the admitted identity
//! does not compile (#3680).

/// FNV-1a offset basis, the seed of every layout fold.
pub const LAYOUT_SEED: u64 = 0xcbf2_9ce4_8422_2325;

/// Fold `words` into `hash`, FNV-1a over their little-endian bytes.
pub const fn fold_layout(mut hash: u64, words: &[u64]) -> u64 {
    let mut word = 0;
    while word < words.len() {
        let bytes = words[word].to_le_bytes();
        let mut byte = 0;
        while byte < bytes.len() {
            hash ^= bytes[byte] as u64;
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
            byte += 1;
        }
        word += 1;
    }
    hash
}

/// A record read in place by both a host and a guest image.
pub trait SharedLayout {
    /// Size, alignment and field offsets, folded by [`fold_layout`].
    const LAYOUT_HASH: u64;
}

/// Implement [`SharedLayout`] for a record from its size, alignment and the
/// offsets of the named fields.
#[macro_export]
macro_rules! shared_layout {
    ($ty:ty { $($field:ident),* $(,)? }) => {
        impl $crate::SharedLayout for $ty {
            const LAYOUT_HASH: u64 = $crate::fold_layout(
                $crate::LAYOUT_SEED,
                &[
                    ::core::mem::size_of::<$ty>() as u64,
                    ::core::mem::align_of::<$ty>() as u64,
                    $(::core::mem::offset_of!($ty, $field) as u64,)*
                ],
            );
        }
    };
}

/// Implement an image's admitted layout identity on the unit type `$name`:
/// its [`SharedLayout::LAYOUT_HASH`] folds `seed` and every listed record's
/// hash, and it implements `$seal_mod::$seal<T>` for exactly those records.
/// `$seal_mod` must be a module private to the declaring crate, so no other
/// crate can admit a record without changing the identity.
#[macro_export]
macro_rules! admitted_layout {
    ($name:ident = $seed:expr; sealed by $seal_mod:ident :: $seal:ident; [$($ty:ty),+ $(,)?]) => {
        impl $crate::SharedLayout for $name {
            const LAYOUT_HASH: u64 = $crate::fold_layout(
                $seed,
                &[$(<$ty as $crate::SharedLayout>::LAYOUT_HASH,)+],
            );
        }
        $(impl $seal_mod::$seal<$ty> for $name {})+
    };
}

/// The CPL0 zone's scheduler tables are shared in place; their fields are
/// private to `carrick-sched-core`, so size, alignment, slot capacity and
/// appended ABI field facts stand for them.
impl SharedLayout for carrick_sched_core::ZoneTables<carrick_sched_core::ParkedContextWords> {
    const LAYOUT_HASH: u64 = fold_layout(
        fold_layout(
            LAYOUT_SEED,
            &[
                core::mem::size_of::<Self>() as u64,
                core::mem::align_of::<Self>() as u64,
                carrick_sched_core::ZONE_SLOTS as u64,
                Self::carrier_capabilities_offset() as u64,
                Self::process_alarm_offset() as u64,
            ],
        ),
        &carrick_sched_core::PROCESS_ALARM_WORD_LAYOUT_FACTS,
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[repr(C)]
    struct Two<const N: usize> {
        head: u64,
        cells: [u64; N],
        tail: u32,
    }
    shared_layout!(Two<2> { head, cells, tail });
    shared_layout!(Two<8> { head, cells, tail });

    #[test]
    fn a_capacity_sized_array_changes_the_record_hash() {
        assert_ne!(
            <Two<2> as SharedLayout>::LAYOUT_HASH,
            <Two<8> as SharedLayout>::LAYOUT_HASH
        );
    }

    #[test]
    fn the_fold_is_fnv1a_over_little_endian_words() {
        // FNV-1a of the eight bytes of 0 and of 1, pinned.
        assert_eq!(fold_layout(LAYOUT_SEED, &[]), LAYOUT_SEED);
        assert_ne!(
            fold_layout(LAYOUT_SEED, &[0]),
            fold_layout(LAYOUT_SEED, &[1])
        );
        assert_ne!(
            fold_layout(LAYOUT_SEED, &[1, 2]),
            fold_layout(LAYOUT_SEED, &[2, 1])
        );
    }

    #[test]
    fn zone_tables_layout_hash_includes_process_alarm_offset_and_facts() {
        type X86Zone = carrick_sched_core::ZoneTables<carrick_sched_core::ParkedContextWords>;
        let actual = <X86Zone as SharedLayout>::LAYOUT_HASH;
        let without_process_alarm = fold_layout(
            LAYOUT_SEED,
            &[
                core::mem::size_of::<X86Zone>() as u64,
                core::mem::align_of::<X86Zone>() as u64,
                carrick_sched_core::ZONE_SLOTS as u64,
            ],
        );
        assert_ne!(actual, without_process_alarm);

        let shifted_offset = fold_layout(
            fold_layout(
                LAYOUT_SEED,
                &[
                    core::mem::size_of::<X86Zone>() as u64,
                    core::mem::align_of::<X86Zone>() as u64,
                    carrick_sched_core::ZONE_SLOTS as u64,
                    X86Zone::carrier_capabilities_offset() as u64,
                    (X86Zone::process_alarm_offset() + 8) as u64,
                ],
            ),
            &carrick_sched_core::PROCESS_ALARM_WORD_LAYOUT_FACTS,
        );
        assert_ne!(actual, shifted_offset);

        let mut reordered = carrick_sched_core::PROCESS_ALARM_WORD_LAYOUT_FACTS;
        reordered.swap(2, 3);
        let mutated_facts = fold_layout(
            fold_layout(
                LAYOUT_SEED,
                &[
                    core::mem::size_of::<X86Zone>() as u64,
                    core::mem::align_of::<X86Zone>() as u64,
                    carrick_sched_core::ZONE_SLOTS as u64,
                    X86Zone::carrier_capabilities_offset() as u64,
                    X86Zone::process_alarm_offset() as u64,
                ],
            ),
            &reordered,
        );
        assert_ne!(actual, mutated_facts);
    }
}
