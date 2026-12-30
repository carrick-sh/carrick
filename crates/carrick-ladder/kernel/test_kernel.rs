//! Nothing here but what every kernel file has to say for itself.
#[cfg(target_arch = "aarch64")]
use carrick_cpu_arm64 as cpu;
#[cfg(target_arch = "x86_64")]
use carrick_cpu_x86 as cpu;
use carrick_guest_linux::Linux;
use carrick_ladder::{
    one_each::Cpu,
    toy::{Toy, ToyWithAClock},
};

carrick_kernel::kernel!(on Cpu: Toy, ToyWithAClock, Linux);
