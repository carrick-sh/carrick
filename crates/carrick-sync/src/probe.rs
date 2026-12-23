//! Throwaway: how long the kernel's lock is held, by who takes it.
#![allow(clippy::all, missing_docs)]
use core::{
    fmt,
    panic::Location,
    sync::atomic::{AtomicPtr, AtomicU64, Ordering::*},
};
pub struct Site {
    at: AtomicPtr<Location<'static>>,
    n: AtomicU64,
    sum: AtomicU64,
    max: AtomicU64,
}
static SITES: [Site; 200] = [const {
    Site {
        at: AtomicPtr::new(core::ptr::null_mut()),
        n: AtomicU64::new(0),
        sum: AtomicU64::new(0),
        max: AtomicU64::new(0),
    }
}; 200];
#[inline(always)]
fn now() -> u64 {
    #[cfg(target_arch = "x86_64")]
    unsafe {
        core::arch::x86_64::_rdtsc()
    }
    #[cfg(target_arch = "aarch64")]
    {
        let v;
        unsafe { core::arch::asm!("mrs {}, cntvct_el0", out(reg) v) };
        v
    }
}
pub fn measured<R>(at: &'static Location<'static>, f: impl FnOnce() -> R) -> R {
    let from = now();
    let r = f();
    let long = now() - from;
    let me = core::ptr::from_ref(at).cast_mut();
    let mut i = (me as usize / 8) % 200;
    for _ in 0..200 {
        let is = SITES[i].at.load(Relaxed);
        if is == me
            || is.is_null()
                && SITES[i]
                    .at
                    .compare_exchange(is, me, Relaxed, Relaxed)
                    .is_ok()
        {
            SITES[i].n.fetch_add(1, Relaxed);
            SITES[i].sum.fetch_add(long, Relaxed);
            SITES[i].max.fetch_max(long, Relaxed);
            break;
        }
        i = (i + 1) % 200;
    }
    r
}
/// How many ticks are a second.
fn a_second() -> u64 {
    #[cfg(target_arch = "x86_64")]
    {
        let r = core::arch::x86_64::__cpuid(0x15);
        u64::from(r.ebx) * u64::from(r.ecx) / u64::from(r.eax.max(1))
    }
    #[cfg(target_arch = "aarch64")]
    {
        let v;
        unsafe { core::arch::asm!("mrs {}, cntfrq_el0", out(reg) v) };
        v
    }
}
/// The longest ones: file:line, the longest and the average in ticks, and how many.
pub struct Top;
impl fmt::Display for Top {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{};", a_second())?;
        let mut below = u64::MAX;
        for _ in 0..11 {
            let Some(s) = SITES
                .iter()
                .filter(|s| s.max.load(Relaxed) < below && s.n.load(Relaxed) != 0)
                .max_by_key(|s| s.max.load(Relaxed))
            else {
                break;
            };
            below = s.max.load(Relaxed);
            let at = unsafe { &*s.at.load(Relaxed) };
            let file = at.file();
            let file = file.rsplit('/').next().unwrap_or(file);
            let n = s.n.load(Relaxed);
            write!(
                f,
                "{file}:{} {below} {} {n};",
                at.line(),
                s.sum.load(Relaxed) / n
            )?;
        }
        Ok(())
    }
}
