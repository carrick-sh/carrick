//! Mistakes that are planted on purpose, to see that a test catches them. They exist only in a build with
//! `--cfg carrick_planted`. In every other build `wrong!` is `false`, and `mistakes!` is nothing.

/// One mistake, and the tests that must catch it.
pub struct Planted {
    /// `crate::Name`.
    pub name: &'static str,
    /// Each as `package test::path`. Every one of them must fail.
    pub tests: &'static [&'static str],
    /// Shows only on this kind of CPU, such as a missing ordering that x86-64 makes up for.
    pub only_on: Option<&'static str>,
}

/// A name in 32 bits, for the boot record. Never 0.
pub const fn mistake_id(name: &str) -> u32 {
    let (mut left, mut hash) = (name.as_bytes(), 0x811c_9dc5u32);
    while let Some((byte, rest)) = left.split_first() {
        hash = (hash ^ *byte as u32).wrapping_mul(0x0100_0193);
        left = rest;
    }
    hash | 1
}

#[cfg(not(carrick_planted))]
mod now {
    /// Nothing is planted in this build.
    pub const fn planted() -> u32 {
        0
    }
    pub const fn plant(_: u32) {}
    #[macro_export]
    macro_rules! wrong {
        ($name:ident) => {
            false
        };
    }
    #[macro_export]
    macro_rules! mistakes {
        ($($anything:tt)*) => {};
    }
}
#[cfg(carrick_planted)]
mod now {
    use core::sync::atomic::{AtomicU32, Ordering::Relaxed};
    static PLANTED: AtomicU32 = AtomicU32::new(0);
    /// A guest is told by its boot record. A host process looks into its environment once.
    pub fn planted() -> u32 {
        #[cfg(not(target_os = "none"))]
        {
            extern crate std;
            static ONCE: std::sync::Once = std::sync::Once::new();
            ONCE.call_once(|| {
                if let Ok(name) = std::env::var("CARRICK_PLANTED") {
                    PLANTED.store(super::mistake_id(&name), Relaxed)
                }
            });
        }
        PLANTED.load(Relaxed)
    }
    pub fn plant(id: u32) {
        PLANTED.store(id, Relaxed)
    }
    #[macro_export]
    macro_rules! wrong {
        ($name:ident) => {
            $crate::planted() == crate::mistakes::Mistake::$name.id()
        };
    }
    #[macro_export]
    macro_rules! mistakes {
        ($($(#[$about:meta])* $name:ident => [$($test:literal),+ $(,)?] $(only_on $cpu:literal)?;)*) => {
            pub(crate) enum Mistake { $($(#[$about])* $name),* }
            impl Mistake {
                pub(crate) const fn id(self) -> u32 {
                    match self { $(Mistake::$name => $crate::mistake_id(concat!(env!("CARGO_CRATE_NAME"), "::", stringify!($name))),)* }
                }
            }
            pub static MISTAKES: &[$crate::Planted] = &[$($crate::Planted {
                name: concat!(env!("CARGO_CRATE_NAME"), "::", stringify!($name)),
                tests: &[$($test),+],
                only_on: { let cpu: Option<&'static str> = None; $(let cpu = Some($cpu);)? cpu },
            }),*];
        };
    }
}
pub use now::*;

/// The ordering that is needed, and the mistake that relaxes it.
#[macro_export]
macro_rules! order {
    ($right:expr, $name:ident) => {
        if $crate::wrong!($name) { ::core::sync::atomic::Ordering::Relaxed } else { $right }
    };
}
