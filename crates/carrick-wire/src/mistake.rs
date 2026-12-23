//! Mistakes that are made on purpose, to see that a test notices them.
//!
//! They exist only in a build with `--cfg carrick_planted`. There every hook is in the code, and at most
//! one is on. In every other build [`wrong!`](crate::wrong!) is `false`, and nobody compiles a list.

/// One mistake, and the tests that must notice it.
#[derive(Clone, Copy, Debug)]
pub struct Planted {
    /// `crate_name::Name`.
    pub name: &'static str,
    /// Each as `package test::path`. All of them must fail.
    pub tests: &'static [&'static str],
    /// The only kind of CPU where it shows, as in [`std::env::consts::ARCH`]. x86-64 makes up for many a
    /// missing barrier, and a CPU layer runs only on its own.
    ///
    /// [`std::env::consts::ARCH`]: https://doc.rust-lang.org/std/env/consts/constant.ARCH.html
    pub only_on: Option<&'static str>,
}
impl Planted {
    /// What stands for it in a boot record.
    pub const fn number(&self) -> u32 {
        mistake_number(self.name)
    }
}

/// A name in 32 bits (FNV-1a). Never 0, which means that nothing is planted. The runner sees to it that
/// no two mistakes share one.
pub const fn mistake_number(name: &str) -> u32 {
    let (mut left, mut hash) = (name.as_bytes(), 0x811c_9dc5u32);
    while let Some((byte, rest)) = left.split_first() {
        hash = (hash ^ *byte as u32).wrapping_mul(0x0100_0193);
        left = rest;
    }
    hash | 1
}

#[cfg(not(carrick_planted))]
mod build {
    /// The number of the mistake that is on. 0 is none, and here it always is.
    pub const fn planted() -> u32 {
        0
    }
    /// Nothing can be planted in this build.
    pub const fn plant(_: u32) {}

    /// Is this mistake on? Goes where it would be made. Its name is in the crate's own `mistakes.rs`.
    #[macro_export]
    macro_rules! wrong {
        ($name:ident) => {
            false
        };
    }
    /// A crate's list: what can go wrong in it, and which tests notice.
    #[macro_export]
    macro_rules! mistakes {
        ($($anything:tt)*) => {};
    }
}
#[cfg(carrick_planted)]
mod build {
    use core::sync::atomic::{AtomicU32, Ordering::Relaxed};

    static NOW: AtomicU32 = AtomicU32::new(0);

    /// The number of the mistake that is on. 0 is none.
    ///
    /// A guest is told by its boot record. A host process looks into its environment, once.
    pub fn planted() -> u32 {
        #[cfg(not(target_os = "none"))]
        {
            extern crate std;
            static ASKED: std::sync::Once = std::sync::Once::new();
            ASKED.call_once(|| {
                if let Ok(name) = std::env::var("CARRICK_PLANTED") {
                    plant(super::mistake_number(&name));
                }
            });
        }
        NOW.load(Relaxed)
    }
    /// For a CPU layer's first lines, before any hook: what its boot record says.
    pub fn plant(number: u32) {
        NOW.store(number, Relaxed);
    }

    /// Is this mistake on? Goes where it would be made. Its name is in the crate's own `mistakes.rs`.
    #[expect(
        clippy::crate_in_macro_def,
        reason = "a mistake is in the list of the crate that has the hook"
    )]
    #[macro_export]
    macro_rules! wrong {
        ($name:ident) => {
            $crate::planted() == crate::mistakes::Mistake::$name.number()
        };
    }
    /// A crate's list: what can go wrong in it, and which tests notice.
    #[macro_export]
    macro_rules! mistakes {
        ($($(#[$about:meta])* $name:ident => [$($test:literal),+ $(,)?] $(only_on $cpu:literal)?;)+) => {
            /// What [`wrong!`]($crate::wrong!) may name in this crate.
            #[derive(Clone, Copy, Debug)]
            pub enum Mistake { $($(#[$about])* $name),+ }
            impl Mistake {
                pub const fn number(self) -> u32 {
                    match self {
                        $(Mistake::$name => $crate::mistake_number($crate::mistakes!(@name $name)),)+
                    }
                }
            }
            pub const MISTAKES: &[$crate::Planted] = &[$($crate::Planted {
                name: $crate::mistakes!(@name $name),
                tests: &[$($test),+],
                only_on: $crate::mistakes!(@cpu $($cpu)?),
            }),+];
        };
        (@name $name:ident) => { concat!(env!("CARGO_CRATE_NAME"), "::", stringify!($name)) };
        (@cpu) => { None };
        (@cpu $cpu:literal) => { Some($cpu) };
    }
}
pub use build::*;

/// The ordering that is needed, and the mistake that relaxes it.
///
/// ```
/// use core::sync::atomic::Ordering::Release;
/// assert_eq!(carrick_wire::order!(Release, TailRelaxed), Release);
/// ```
#[macro_export]
macro_rules! order {
    ($right:expr, $name:ident) => {
        if $crate::wrong!($name) {
            ::core::sync::atomic::Ordering::Relaxed
        } else {
            $right
        }
    };
}
