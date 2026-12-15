//! `carrick-vmm-bhyve` binary stub.
//!
//! The standalone `run-elf` bypass path (`run_elf_bhyve` over the M2
//! `run_elf_service_loop`) is retired (#4085).

fn main() {
    eprintln!("carrick-vmm-bhyve standalone run-elf is retired (#4085); use `carrick run`");
    std::process::exit(1);
}
