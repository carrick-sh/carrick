// carrick-kvm, `create`: KVM_SET_USER_MEMORY_REGION needs the host address of RAM.
use carrick_machine::*;
fn region(ram: &GuestRam) -> (u64, u64, *const u8) { (ram.base().0, ram.len(), ram.host.as_ptr()) }
fn main(){ let _: fn(&GuestRam) -> _ = region; }
