use core::sync::atomic::AtomicU64;
pub mod invalidation;
static NEXT_ROOT_RETIREMENT_NONCE: AtomicU64 = AtomicU64::new(1);
/// # Safety
/// see the source
pub unsafe trait InvalidationProof<G> { fn generation(&self) -> G; }
