//! Does the interface fit the leaves that come next? Each has the fields that `spike/4400-bare`
//! needed, and no bodies. Whoever lands the real crate deletes its part.
#![expect(dead_code, reason = "nothing reads the fields yet")]
use carrick_arch::*;
use carrick_kernel::run;
use carrick_wire::BootRecord;
use std::{ptr::NonNull, sync::atomic::AtomicU32};

mod x86 {
    use super::*;

    /// `carrick-cpu-x86`.
    pub struct X86;
    /// No field for a segment or a privilege level: the way back to user mode writes constants.
    #[derive(Clone)]
    pub struct Regs {
        general: [u64; 15],
        sp: u64,
        pc: u64,
        flags: u64,
    }
    #[repr(C, align(64))]
    pub struct Extra {
        vectors: [u8; 832],
        fs_base: u64,
        gs_base: u64,
    }
    impl Default for Extra {
        fn default() -> Self {
            Extra {
                vectors: [0; 832],
                fs_base: 0,
                gs_base: 0,
            }
        }
    }
    pub struct Pte;
    /// No tag at first: loading CR3 drops every user translation.
    pub struct Root(Frame);
    pub struct Flushing {
        generation: u64,
        interrupted: u64,
    }
    impl Flush for Flushing {
        fn wait(self) {
            todo!("until each interrupted CPU has reached the generation, or left the space")
        }
    }
    impl UserRegs for Regs {
        fn start(_: UserVa, _: UserVa) -> Self {
            todo!()
        }
        fn pc(&self) -> u64 {
            self.pc
        }
        fn sp(&self) -> u64 {
            0
        }
        fn call_words(&self) -> (u64, [u64; 6]) {
            (0, [0; 6])
        }
        fn mark(&self) -> Mark {
            Mark::of(&[])
        }
    }
    impl PteFormat for Pte {
        fn encode(_: Entry) -> u64 {
            todo!()
        }
        fn decode(_: u64) -> Entry {
            todo!()
        }
    }
    // SAFETY: nothing calls it.
    #[rustfmt::skip]
    unsafe impl Arch for X86 {
        type Regs = Regs;
        type Extra = Extra;
        type Pte = Pte;
        type Root = Root;
        type Flush = Flushing;
        fn enter_user(_: &mut Regs) -> Left { todo!("IRETQ, and back through a gate") }
        fn save_extra(_: &mut Extra) { todo!("XSAVE, and both segment bases") }
        fn load_extra(_: &Extra) { todo!() }
        unsafe fn switch(_: *mut SavedSp, _: SavedSp) { todo!() }
        fn prepare_stack(_: &mut KernelStack, _: extern "C" fn(usize) -> !, _: usize) -> SavedSp { todo!() }
        const STACKS: usize = 1 << 16;
        unsafe fn map_stack(_: usize, _: [Frame; KernelStack::PAGES], _: Frame) -> (KernelStack, Option<Frame>) { todo!() }
        unsafe fn unmap_stack(_: usize) -> [Frame; KernelStack::PAGES] { todo!() }
        fn flush_stacks(_: &[usize]) -> Flushing { todo!() }
        fn stack_at(_: usize) -> NonNull<u8> { todo!() }
        fn own_stack_use(_: CpuId) -> StackUse { todo!("the fuller one of two") }
        unsafe fn new_root(_: Frame) -> Root { todo!("copy the kernel half of the table") }
        unsafe fn activate(_: &Root) { todo!("CR3") }
        fn activate_kernel() { todo!() }
        fn flush(_: &Root, _: VaRange) -> Flushing { todo!("one interrupt to every CPU that has the space") }
        fn may_write_now(_: &Root, _: UserVa) -> Told { todo!("nothing: a CPU that refuses forgets its entry") }
        fn publish_entries() { todo!("nothing: no CPU remembers an absent entry") }
        fn publish_code(_: Frame) { todo!("nothing: caches are coherent with stores") }
        fn store_halves(_: &[AtomicU32; 2], _: u64) { todo!("MOV") }
        fn window(_: Frame) -> NonNull<u8> { todo!() }
        unsafe fn read_user(_: *mut u8, _: UserVa, _: usize) -> usize { todo!() }
        unsafe fn write_user(_: UserVa, _: *const u8, _: usize) -> usize { todo!() }
        unsafe fn write_user_bytes(_: UserVa, _: &[u8]) -> usize { todo!() }
        fn user_u32(_: UserVa, _: UserOp) -> Result<u32, Refused> { todo!() }
        fn cpu() -> &'static CpuHead { todo!("through GS") }
        fn now() -> Ticks { todo!("RDTSC") }
        fn alarm(_: Option<Ticks>) { todo!("the TSC deadline register") }
        fn idle() { todo!("STI; HLT") }
        fn wake(_: CpuId) { todo!("the x2APIC command register") }
        fn doorbell() { todo!("OUT to port 0x10") }
        fn halt(_: HaltCode) -> ! { todo!() }
    }
}

/// What the kernel file's binary supplies, and each leaf calls on every CPU.
fn kernel_main<A: Arch>(record: &'static BootRecord, cpu: CpuId) -> ! {
    run::<A>(record, cpu, |_, _| Ok(()))
}

#[test]
fn every_leaf_fits() {
    let _: fn(&'static BootRecord, CpuId) -> ! = kernel_main::<x86::X86>;
}
