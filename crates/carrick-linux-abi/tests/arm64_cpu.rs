//! What a program on real arm64 Linux hears of its CPU.
#![cfg(all(target_os = "linux", target_arch = "aarch64"))]
use std::{
    arch::{asm, global_asm},
    fs,
    sync::atomic::{AtomicI32, Ordering::SeqCst},
};

// One function of `mrs x0, S3_op1_CRn_CRm_op2; ret` for each number. The assembler takes the number itself.
global_asm!(
    ".text",
    ".balign 8",
    "reads:",
    ".set n, 0",
    ".rept 0x4000",
    // op0 is 3. `n` is op1, CRn, CRm and op2.
    ".inst 0xd5380000 | (n << 5)",
    "ret",
    ".set n, n + 1",
    ".endr",
);
unsafe extern "C" {
    static reads: [u32; 0];
}
static CAUGHT: AtomicI32 = AtomicI32::new(0);

extern "C" fn caught(signal: i32, info: *mut libc::siginfo_t, context: *mut libc::c_void) {
    // SAFETY: Linux hands us both.
    unsafe {
        CAUGHT.store(signal << 8 | (*info).si_code, SeqCst);
        (*context.cast::<libc::ucontext_t>()).uc_mcontext.pc += 4;
    }
}
fn read(number: usize) -> Result<u64, i32> {
    CAUGHT.store(0, SeqCst);
    let value: u64;
    // SAFETY: it reads a register, or the handler goes on behind it.
    unsafe {
        asm!("blr {at}", at = in(reg) (&raw const reads).cast::<u8>().add(number * 8),
            inout("x0") 0xdead_beefu64 => value, out("x30") _)
    }
    match CAUGHT.load(SeqCst) {
        0 => Ok(value),
        signal => Err(signal),
    }
}

#[test]
fn what_it_answers() {
    // SAFETY: the handler is right for all three signals.
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = caught as *const () as usize;
        action.sa_flags = libc::SA_SIGINFO;
        for signal in [libc::SIGILL, libc::SIGSEGV, libc::SIGBUS] {
            assert_eq!(libc::sigaction(signal, &action, std::ptr::null_mut()), 0);
        }
    }
    for number in 0..0x4000 {
        let (op1, crn, crm, op2) = (number >> 11, number >> 7 & 15, number >> 3 & 15, number & 7);
        match read(number) {
            Ok(value) => println!("S3_{op1}_C{crn}_C{crm}_{op2} = {value:#018x}"),
            Err(why) if (op1, crn) == (0, 0) => println!(
                "S3_{op1}_C{crn}_C{crm}_{op2} : signal {} code {}",
                why >> 8,
                why & 255
            ),
            Err(_) => {}
        }
    }
    // Into no register at all, and a write.
    CAUGHT.store(0, SeqCst);
    // SAFETY: as above.
    unsafe { asm!("mrs xzr, midr_el1") }
    println!("mrs xzr: {:#x}", CAUGHT.swap(0, SeqCst));
    // SAFETY: as above.
    unsafe { asm!("msr S3_0_C0_C4_0, xzr") }
    println!("msr: {:#x}", CAUGHT.swap(0, SeqCst));
    for key in [16, 26, 29, 30] {
        // SAFETY: always allowed.
        println!("aux {key} = {:#x}", unsafe { libc::getauxval(key) });
    }
    let about = fs::read_to_string("/proc/cpuinfo").unwrap();
    println!("{}", about.split("\n\n").next().unwrap());
    println!("{}", fs::read_to_string("/proc/version").unwrap());
}
