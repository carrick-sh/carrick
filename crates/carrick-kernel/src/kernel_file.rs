//! What a kernel file says for itself: [`kernel!`](crate::kernel).
use carrick_wire::{MAX_PERSONALITIES, PersonalityName, check};

/// A kernel file, with these personalities in it: `carrick_kernel::kernel!(Linux);`. That is all that such a file says, beside which
/// CPU it is for.
///
/// Each is a [`Linked`](crate::Linked) type with the kernel's [`Sys`](carrick_mem::Sys) as its only parameter. From this one list come
/// both the names in the file's ELF note and the personalities that the kernel has. They have the order of the list.
///
/// `cpu` has to be the CPU's crate where this stands, such as `use carrick_cpu_x86 as cpu;`. The core names no CPU itself. A kernel
/// for tests can have a CPU of its own around that one: `kernel!(on Cpu: Toy, Linux)`.
///
/// It has what a program has only once, such as its panic handler. So it stands once in a kernel file.
#[macro_export]
macro_rules! kernel {
    (on $cpu:ty: $($kind:ident),* $(,)?) => {
        const _: () = {
            static RECORD: $crate::file::Record = $crate::file::Record::new();

            #[unsafe(no_mangle)]
            fn kernel_main(record: &'static $crate::file::BootRecord, cpu: $crate::file::CpuId) -> ! {
                RECORD.is(record);
                $crate::run::<$cpu>(record, cpu, |kinds, at| {
                    $(kinds.link::<$kind<$crate::file::Real<$cpu>>>(at)?;)*
                    Ok(())
                })
            }
            #[panic_handler]
            fn panic(info: &::core::panic::PanicInfo<'_>) -> ! {
                RECORD.panicked::<$cpu>(info)
            }
            #[used]
            #[unsafe(link_section = ".note.carrick")]
            static NOTE: $crate::file::ElfNote = cpu::note($crate::file::names([
                $(<$kind<$crate::file::Real<$cpu>> as $crate::Named>::NAME),*
            ]));
            /// For tools on the host. No machine loads it: `kernel.ld`.
            #[used]
            #[unsafe(link_section = ".carrick.threads")]
            static THREADS: $crate::file::ThreadMap = $crate::thread_map::<$cpu>();
        };
    };
    ($($kind:ident),* $(,)?) => {
        $crate::kernel!(on cpu::Cpu: $($kind),*);
    };
}

/// What [`kernel!`](crate::kernel) needs, so that the file itself needs no other crate of ours for it.
#[doc(hidden)]
#[expect(
    clippy::disallowed_types,
    reason = "Relaxed: whoever reads the record's place has put it there itself, and every CPU puts the same"
)]
pub mod file {
    pub use super::names;
    pub use crate::Real;
    use crate::panicked;
    pub use carrick_arch::CpuId;
    use carrick_arch::{Arch, HaltCode};
    use carrick_wire::wrong;
    pub use carrick_wire::{BootRecord, ElfNote, ThreadMap};
    use core::{
        panic::PanicInfo,
        ptr::{self, null_mut},
        sync::atomic::{AtomicPtr, Ordering::Relaxed},
    };

    /// Where the panic handler finds the boot record.
    pub struct Record(AtomicPtr<BootRecord>);
    impl Record {
        #[expect(clippy::new_without_default, reason = "it's for a static")]
        pub const fn new() -> Record {
            Record(AtomicPtr::new(null_mut()))
        }
        /// Each CPU says so before anything else. They all have the same one.
        pub fn is(&self, record: &'static BootRecord) {
            if !wrong!(NobodyKeepsTheRecord) {
                self.0.store(ptr::from_ref(record).cast_mut(), Relaxed)
            }
        }
        /// `None` before [`is`](Record::is).
        pub(super) fn get(&self) -> Option<&'static BootRecord> {
            // SAFETY: only `is` changes it, and puts a `&'static` there. Nobody writes to that.
            unsafe { self.0.load(Relaxed).as_ref() }
        }
        /// For the panic handler. The CPU's own start comes before [`is`](Record::is). If something panics there, nobody knows yet
        /// where its words go, so the machine just halts.
        pub fn panicked<A: Arch>(&self, info: &PanicInfo<'_>) -> ! {
            match self.get() {
                Some(record) => panicked::<A>(record, info),
                None => A::halt(HaltCode::FATAL),
            }
        }
    }
}

/// The names in a file's ELF note. A file that has none of them, too many, or one of them twice isn't built:
///
/// ```
/// use carrick_kernel::file::names;
/// use carrick_wire::PersonalityName;
/// const A: PersonalityName = PersonalityName::of(b"a");
/// const B: PersonalityName = PersonalityName::of(b"b");
/// const C: PersonalityName = PersonalityName::of(b"c");
/// const D: PersonalityName = PersonalityName::of(b"d");
/// const _: [PersonalityName; 4] = names([A]);
/// const _: [PersonalityName; 4] = names([A, B, C, D]);
/// ```
/// ```compile_fail,E0080
/// # use carrick_kernel::file::names;
/// # use carrick_wire::PersonalityName;
/// const _: [PersonalityName; 4] = names([]);
/// ```
/// ```compile_fail,E0080
/// # use carrick_kernel::file::names;
/// # use carrick_wire::PersonalityName;
/// # const A: PersonalityName = PersonalityName::of(b"a");
/// # const B: PersonalityName = PersonalityName::of(b"b");
/// # const C: PersonalityName = PersonalityName::of(b"c");
/// # const D: PersonalityName = PersonalityName::of(b"d");
/// const E: PersonalityName = PersonalityName::of(b"e");
/// const _: [PersonalityName; 4] = names([A, B, C, D, E]);
/// ```
/// ```compile_fail,E0080
/// # use carrick_kernel::file::names;
/// # use carrick_wire::PersonalityName;
/// # const A: PersonalityName = PersonalityName::of(b"a");
/// # const B: PersonalityName = PersonalityName::of(b"b");
/// const _: [PersonalityName; 4] = names([A, B, A]);
/// ```
///
/// Bare: `N` is a count of names.
#[doc(hidden)]
pub const fn names<const N: usize>(
    names: [PersonalityName; N],
) -> [PersonalityName; MAX_PERSONALITIES] {
    check(N > 0, "a kernel file names at least one personality");
    check(
        N <= MAX_PERSONALITIES,
        "a kernel file names more personalities than there is room for",
    );
    let mut all = [PersonalityName::of(b""); MAX_PERSONALITIES];
    let mut left = names.as_slice();
    while let Some((name, others)) = left.split_first() {
        let mut others_left = others;
        while let Some((other, rest)) = others_left.split_first() {
            check(
                !name.is(*other),
                "a kernel file names one personality twice",
            );
            others_left = rest
        }
        left = others
    }
    all.split_at_mut(N).0.copy_from_slice(&names);
    all
}

#[cfg(test)]
mod tests {
    use super::file::{BootRecord, Record};
    use carrick_wire::Cursor;
    use std::{boxed::Box, ptr};

    /// The CPU's own start can panic before `is`. Then there is nothing to read.
    #[test]
    fn a_record_is_there_once_somebody_has_said_so() {
        let place = Record::new();
        assert!(place.get().is_none(), "nobody has said so yet");
        let bytes = [0; size_of::<BootRecord>()];
        let record: BootRecord = Cursor::new(&bytes).take().expect("as long as one");
        let record = Box::leak(Box::new(record));
        place.is(record);
        let is_it = place.get().is_some_and(|its| ptr::eq(its, record));
        assert!(is_it, "it isn't there")
    }
}
