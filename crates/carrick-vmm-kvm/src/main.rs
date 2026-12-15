//! `carrick-vmm-kvm` binary stub.
//!
//! There is no standalone `run-elf` on KVM: x86_64 guests run through the
//! shared CPL0 carrier (`carrick run`, #4077) and the standalone aarch64
//! `run_elf_kvm` bring-up loop is retired (#4085).

fn main() {
    eprintln!("carrick-vmm-kvm standalone run-elf is retired (#4077, #4085); use `carrick run`");
    std::process::exit(1);
}
