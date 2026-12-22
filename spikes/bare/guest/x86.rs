//! x86-64: x2APIC, TSC deadline timer, IDT, one TSS per CPU for user mode.
use crate::{Irq, abi::*, on_fault, on_irq};
use core::arch::{asm, global_asm};
use core::sync::atomic::{AtomicU64, Ordering::SeqCst};

const HOST: u8 = 0x40; // the host raises this one by MSI
const PEER: u8 = 0x41;
const FLUSH: u8 = 0x42;
const ALARM: u8 = 0x43;
const LEAVE: u8 = 0x80;
const NMI: u64 = 2;

// One 16-byte stub per vector pushes a zero error code where the CPU doesn't
// push one, then the vector. The CPU aligned the stack to 16 beforehand.
global_asm!(
    ".balign 16",
    "stubs:",
    ".set v, 0",
    ".rept 256",
    ".balign 16",
    ".if !((v == 8) || (v >= 10 && v <= 14) || (v == 17) || (v == 21))",
    "push 0",
    ".endif",
    "push v",
    "jmp trap",
    ".set v, v + 1",
    ".endr",
    "trap:",
    "push rax; push rcx; push rdx; push rsi; push rdi",
    "push r8; push r9; push r10; push r11",
    "mov rdi, rsp",
    "call {on_trap}",
    "pop r11; pop r10; pop r9; pop r8",
    "pop rdi; pop rsi; pop rdx; pop rcx; pop rax",
    "add rsp, 16",
    "iretq",
    // enter_user(rdi = slot, rsi = user stack, rdx = &tss.rsp0, rcx = entry)
    "enter_user_asm:",
    "push rbx; push rbp; push r12; push r13; push r14; push r15",
    "sub rsp, 8", // the CPU aligns to 16 before it pushes a frame
    "mov [rdx], rsp",
    "push 0x1b; push rsi; push 0x202; push 0x23; push rcx",
    "iretq",
    // `int LEAVE` from user mode: the CPU is back on the saved kernel stack.
    "leave:",
    "add rsp, 48",
    "sti",
    "pop r15; pop r14; pop r13; pop r12; pop rbp; pop rbx",
    "ret",
    on_trap = sym on_trap,
);
unsafe extern "C" {
    static stubs: u8;
    static leave: u8;
    fn enter_user_asm(c: &Slot, stack: u64, rsp0: *mut u64, entry: u64);
}

#[repr(C)]
struct Frame {
    saved: [u64; 9],
    vector: u64,
    code: u64,
    rip: u64,
}

extern "C" fn on_trap(frame: &Frame) {
    let kind = match frame.vector as u8 {
        HOST => Irq::Host,
        PEER => Irq::Peer,
        FLUSH => Irq::Flush,
        ALARM => Irq::Alarm,
        _ if frame.vector == NMI => return on_irq(Irq::Flush),
        0xff => return, // spurious: no end-of-interrupt
        _ => {
            let address: u64;
            // SAFETY: reads the fault address.
            unsafe { asm!("mov {}, cr2", out(reg) address) };
            let address = if frame.vector == 14 { address } else { 0 };
            return on_fault(frame.vector, frame.code, frame.rip, address);
        }
    };
    on_irq(kind);
    wrmsr(0x80b, 0); // x2APIC end of interrupt
}

#[repr(C, align(16))]
struct Tables {
    gdt: [u64; 7],
    _pad: u64,
    /// The TSS starts 4 bytes in, so `rsp0` (TSS offset 4) is aligned.
    tss: [u64; 14],
}
static mut CPUS: [Tables; MAX_CPUS] = [const { Tables { gdt: [0; 7], _pad: 0, tss: [0; 14] } }; MAX_CPUS];
static mut IDT: [[u64; 2]; 256] = [[0; 2]; 256];

fn wrmsr(msr: u32, value: u64) {
    // SAFETY: only this file's fixed MSRs.
    unsafe { asm!("wrmsr", in("ecx") msr, in("eax") value as u32, in("edx") (value >> 32) as u32) }
}
fn rdmsr(msr: u32) -> u64 {
    let (low, high): (u32, u32);
    // SAFETY: only this file's fixed MSRs.
    unsafe { asm!("rdmsr", in("ecx") msr, out("eax") low, out("edx") high) };
    (high as u64) << 32 | low as u64
}

/// The host starts each CPU in long mode with GS at its slot.
pub fn init(c: &'static Slot) {
    // SAFETY: each CPU writes its own tables; all write the same IDT bytes.
    unsafe {
        let t = &raw mut CPUS[c.id as usize];
        let tss = &raw mut (*t).tss as u64 + 4;
        (*t).gdt = [
            0,
            0x00af_9b00_0000_ffff, // 0x08 kernel code
            0x00cf_9300_0000_ffff, // 0x10 kernel data
            0x00cf_f300_0000_ffff, // 0x18 user data
            0x00af_fb00_0000_ffff, // 0x20 user code
            0x67 | (tss & 0xff_ffff) << 16 | 0x89 << 40 | (tss >> 24 & 0xff) << 56,
            tss >> 32,
        ];
        *((tss + 0x66) as *mut u16) = 0x68; // no I/O bitmap
        for v in 0..256 {
            let at = if v == LEAVE as u64 { &raw const leave as u64 } else { &raw const stubs as u64 + v * 16 };
            let dpl = if v == LEAVE as u64 { 3 } else { 0 };
            IDT[v as usize] =
                [at & 0xffff | 0x08 << 16 | (0x8e | dpl << 5) << 40 | (at >> 16 & 0xffff) << 48, at >> 32];
        }
        let gdtr = [(6 * 8 + 7) << 48, &raw const (*t).gdt as u64];
        let idtr = [0xfff << 48, &raw const IDT as u64];
        asm!("lgdt [{}]", "lidt [{}]", "ltr {:x}",
            in(reg) (&raw const gdtr as u64) + 6, in(reg) (&raw const idtr as u64) + 6, in(reg) 0x28);
    }
    wrmsr(0x1b, rdmsr(0x1b) | 0xc00); // x2APIC on
    wrmsr(0x80f, 0x1ff);
    wrmsr(0x808, 0);
    wrmsr(0x832, 1 << 18 | ALARM as u64); // timer: TSC deadline mode
    wrmsr(0x4b56_4d03, &raw const c.steal as u64 | 1); // KVM's steal-time record
    irqs_on();
}

pub fn me() -> &'static Slot {
    let id: u64;
    // SAFETY: GS is this CPU's slot, whose first word is its id.
    unsafe { asm!("mov {}, gs:[0]", out(reg) id, options(nostack, pure, readonly)) };
    &crate::shared().cpu[id as usize]
}
pub fn now() -> u64 {
    let (low, high): (u32, u32);
    // SAFETY: LFENCE keeps the read from moving before earlier loads.
    unsafe { asm!("lfence; rdtsc", out("eax") low, out("edx") high, options(nostack)) };
    (high as u64) << 32 | low as u64
}
pub fn irqs_on() {
    // SAFETY: the IDT is live. The NOP ends STI's one-instruction shadow.
    unsafe { asm!("sti; nop") }
}
pub fn irqs_off() {
    // SAFETY: always allowed in kernel mode.
    unsafe { asm!("cli") }
}
/// Idle only if `nothing` is still true with interrupts off. STI takes effect
/// after the next instruction, so no interrupt fits between it and HLT.
pub fn idle_while(c: &Slot, nothing: impl Fn() -> bool, broken: bool) {
    if !broken {
        irqs_off();
    }
    if nothing() {
        c.idle_since.store(now(), SeqCst);
        // SAFETY: an interrupt ends HLT.
        unsafe { if broken { asm!("hlt") } else { asm!("sti; hlt") } }
        c.idle_since.store(0, SeqCst);
    }
    irqs_on();
}
pub fn host(code: u64) {
    // SAFETY: port 0x10 leaves for the host's CPU thread.
    unsafe { asm!("out 0x10, eax", in("eax") code as u32) }
}
pub fn kernel_bell() {
    // SAFETY: port 0x20 is an ioeventfd: the hypervisor signals it itself.
    unsafe { asm!("out 0x20, eax", in("eax") 0) }
}
/// An exit the hypervisor finishes without its userspace.
pub fn kernel_exit() {
    core::arch::x86_64::__cpuid(0);
}
/// One write reaches any set of the first 16 CPUs (x2APIC logical cluster 0).
pub fn interrupt(mask: u64, kind: Irq) {
    wrmsr(0x830, mask << 32 | 1 << 11 | vector(kind));
}
pub fn nmi(mask: u64) {
    wrmsr(0x830, mask << 32 | 1 << 11 | 0b100 << 8);
}
fn vector(kind: Irq) -> u64 {
    match kind {
        Irq::Host => HOST as u64,
        Irq::Peer => PEER as u64,
        Irq::Flush => FLUSH as u64,
        Irq::Alarm => ALARM as u64,
    }
}
pub fn set_alarm(due: u64) {
    wrmsr(0x6e0, due);
}
pub fn flush_local(address: u64) {
    // SAFETY: only drops a cached translation.
    unsafe { asm!("invlpg [{}]", in(reg) address) }
}
/// Has the host parked this CPU's thread? If so, ask KVM to flush it before it
/// runs again. Either answer is final: KVM swaps the word as it resumes the CPU.
pub fn parked(c: &Slot, mark: bool) -> bool {
    let word = &c.steal.0[4];
    match word.load(SeqCst) {
        1 if mark => word.compare_exchange(1, 3, SeqCst, SeqCst).is_ok(),
        state => state & 1 != 0,
    }
}
pub fn flush_everywhere(_: u64) {}
pub fn map_page(entry: &AtomicU64, frame: u64) {
    entry.store(frame | 0x67, SeqCst); // present, write, user, accessed, dirty
}
pub fn facts() -> [u64; 0] {
    []
}
pub fn table(pa: u64) -> u64 {
    pa | 7
}
pub fn private_page(pa: u64) -> u64 {
    pa | 0x63 // not global
}
/// Without process-context ids, which this machine doesn't offer, every switch
/// drops all translations that aren't global.
pub fn switch_space(root: u64, _id: u64) {
    let top = if root == TABLES { TABLES + 0x10_0000 } else { root + 0x4000 };
    // SAFETY: every root maps the kernel alike.
    unsafe { asm!("mov cr3, {}", in(reg) top) }
}
pub fn flush_ids(_: u64) {}
pub fn map_code(entry: &AtomicU64, frame: u64) {
    entry.store(frame | 0x61, SeqCst); // read-only, executable
}
pub fn function_returning(value: u64) -> u64 {
    0xb8 | value << 8 | 0xc3 << 40 // mov eax, value; ret
}
pub fn publish_code(_: u64) {} // caches are coherent with stores
pub fn publish_all_code() {}
pub fn forget_fetched_code() {
    core::arch::x86_64::__cpuid(0); // serializes
}
pub fn enter_user(c: &Slot) {
    let stack = STACKS + c.id * STACK_SIZE + STACK_SIZE / 2 - 8;
    // SAFETY: rsp0 is this CPU's own; returns when user code runs `int LEAVE`.
    unsafe {
        let rsp0 = (&raw mut CPUS[c.id as usize].tss).cast::<u64>().add(1);
        enter_user_asm(c, stack, rsp0, crate::user_main as *const () as u64);
    }
}
pub fn leave_user() -> ! {
    // SAFETY: the one gate user mode may call; never returns here.
    unsafe { asm!("int 0x80", options(noreturn)) }
}
