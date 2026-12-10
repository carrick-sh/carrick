//! KVM's `TimerDelivery`. The Linux/KVM backend has no kqueue signal pump, so
//! interval-timer delivery outside HVPatch is the shared wall-clock fallback
//! thread: `arm_itimer` returns `false`, and the dispatch arm spawns
//! `carrick_timer_core::itimer::run_fallback`. POSIX per-process timer identity,
//! arm state, and timing live on the carrier kernel's one timer owner. This lane
//! supplies only the shared publish-and-kick delivery used when that owner fires.
/// KVM's `TimerDelivery`: alias to [`carrick_hal::FallbackTimerDelivery`].
pub type KvmTimerDelivery = carrick_hal::FallbackTimerDelivery;
