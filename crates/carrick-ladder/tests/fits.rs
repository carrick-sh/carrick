//! Does the interface fit the three leaves that come next? Each has the fields that `spike/4400-bare`
//! needed, and no bodies. Whoever lands the real crate deletes its part.
#![expect(dead_code, reason = "nothing reads the fields yet")]
use carrick_arch::*;
use carrick_kernel::{Kinds, Real, run};
use carrick_machine::*;
use carrick_wire::BootRecord;
use std::{
    ffi::c_void,
    ptr::NonNull,
    sync::{Arc, Mutex, atomic::AtomicU64},
};

mod hvf {
    use super::*;

    /// `carrick-hvf`. The machine itself is the process, so there is no handle to keep.
    pub struct Hvf {
        ram: Arc<GuestRam>,
        bell: Arc<dyn Bell>,
        /// `hv_vcpu_t`, for `hv_vcpus_exit` from another thread.
        cpus: Vec<AtomicU64>,
        images: Mutex<Vec<ImageFile>>,
    }
    pub struct HvfCpu {
        vm: Arc<Hvf>,
        cpu: u64,
        exit: *const c_void,
        seat: Seated,
    }

    fn create_vcpu() -> (u64, *const c_void) {
        todo!("hv_vcpu_create, registers, and a time-constraint policy for this thread")
    }

    impl Backend for Hvf {
        type Cpu = HvfCpu;
        type Options = ();
        const ELF_MACHINE: u32 = 183;
        fn create(_: &VmConfig, _: (), _: Arc<dyn Bell>) -> Result<(Hvf, HostFacts), CreateError> {
            todo!("hv_vm_create, hv_gic_create. platform: distributor, redistributors, first SPI")
        }
        fn ram(&self) -> &Arc<GuestRam> {
            &self.ram
        }
        fn map_image(&self, image: ImageFile) -> Result<Gpa, MapError> {
            self.images.lock().unwrap().push(image);
            todo!("hv_vm_map, to read and to execute")
        }
        fn bind(self: &Arc<Self>, seat: Seat, _: &EntryState) -> Result<HvfCpu, CpuError> {
            let (cpu, exit) = create_vcpu();
            Ok(HvfCpu {
                vm: self.clone(),
                cpu,
                exit,
                seat: seat.sit(),
            })
        }
        fn interrupt(&self, _: CpuId) {
            todo!("hv_gic_set_spi")
        }
        fn kick(&self, _: CpuId) {
            todo!("hv_vcpus_exit")
        }
    }
    impl Cpu for HvfCpu {
        fn seat(&self) -> &Seated {
            &self.seat
        }
        fn run(&mut self, _: &Sealed) -> Stop {
            self.vm.bell.ring(self.seat.id());
            todo!("hv_vcpu_run. HVC rings the bell, CANCELED is a kick")
        }
        fn registers(&mut self) -> Result<RegisterFile, CpuError> {
            todo!("hv_vcpu_get_reg")
        }
    }
    impl Drop for HvfCpu {
        fn drop(&mut self) {
            todo!("hv_vcpu_destroy, on this same thread")
        }
    }
}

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
        fn enter_user(_: &mut Regs) -> Trap { todo!("IRETQ, and back through a gate") }
        fn save_extra(_: &mut Extra) { todo!("XSAVE, and both segment bases") }
        fn load_extra(_: &Extra) { todo!() }
        unsafe fn switch(_: *mut SavedSp, _: SavedSp) { todo!() }
        fn prepare_stack(_: &mut KernelStack, _: extern "C" fn(usize) -> !, _: usize) -> SavedSp { todo!() }
        const STACKS: usize = 1 << 16;
        unsafe fn map_stack(_: usize, _: [Frame; KernelStack::PAGES], _: Frame) -> (KernelStack, Option<Frame>) { todo!() }
        unsafe fn new_root(_: Frame) -> Root { todo!("copy the kernel half of the table") }
        unsafe fn activate(_: &Root) { todo!("CR3") }
        fn activate_kernel() { todo!() }
        fn flush(_: &Root, _: VaRange) -> Flushing { todo!("one interrupt to every CPU that has the space") }
        fn publish_code(_: Frame) { todo!("nothing: caches are coherent with stores") }
        fn window(_: Frame) -> NonNull<u8> { todo!() }
        unsafe fn copy_user(_: *mut u8, _: *const u8, _: usize) -> usize { todo!() }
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

mod arm64 {
    use super::*;

    /// `carrick-cpu-arm64`.
    pub struct Arm64;
    /// `flags` holds only the bits that a program may change.
    #[derive(Clone)]
    pub struct Regs {
        general: [u64; 31],
        sp: u64,
        pc: u64,
        flags: u64,
    }
    #[derive(Default)]
    pub struct Extra {
        vectors: [u128; 32],
        fpcr: u64,
        fpsr: u64,
        tpidr: u64,
    }
    pub struct Pte;
    /// The id changes when the ids roll over, which an M1's 8 bits make common.
    pub struct Root(Frame, AtomicU64);
    /// The hardware broadcasts it, so there is nothing to remember.
    pub struct Flushing;
    impl Flush for Flushing {
        fn wait(self) {
            todo!("DSB ISH")
        }
    }
    impl UserRegs for Regs {
        fn start(_: UserVa, _: UserVa) -> Self {
            todo!()
        }
        fn pc(&self) -> u64 {
            self.pc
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
    unsafe impl Arch for Arm64 {
        type Regs = Regs;
        type Extra = Extra;
        type Pte = Pte;
        type Root = Root;
        type Flush = Flushing;
        fn enter_user(_: &mut Regs) -> Trap { todo!("ERET, and back through a vector") }
        fn save_extra(_: &mut Extra) { todo!("32 vector registers, and TPIDR_EL0") }
        fn load_extra(_: &Extra) { todo!() }
        unsafe fn switch(_: *mut SavedSp, _: SavedSp) { todo!() }
        fn prepare_stack(_: &mut KernelStack, _: extern "C" fn(usize) -> !, _: usize) -> SavedSp { todo!() }
        const STACKS: usize = 1 << 16;
        unsafe fn map_stack(_: usize, _: [Frame; KernelStack::PAGES], _: Frame) -> (KernelStack, Option<Frame>) { todo!() }
        unsafe fn new_root(_: Frame) -> Root { todo!("an id; the kernel has a table of its own") }
        unsafe fn activate(_: &Root) { todo!("TTBR0_EL1, with the id") }
        fn activate_kernel() { todo!() }
        fn flush(_: &Root, _: VaRange) -> Flushing { todo!("TLBI VAE1IS") }
        fn publish_code(_: Frame) { todo!("DC CVAU, then IC IVAU or IC IALLUIS") }
        fn window(_: Frame) -> NonNull<u8> { todo!() }
        unsafe fn copy_user(_: *mut u8, _: *const u8, _: usize) -> usize { todo!() }
        fn user_u32(_: UserVa, _: UserOp) -> Result<u32, Refused> { todo!() }
        fn cpu() -> &'static CpuHead { todo!("TPIDR_EL1") }
        fn now() -> Ticks { todo!("CNTVCT_EL0") }
        fn alarm(_: Option<Ticks>) { todo!("CNTV_CVAL_EL0") }
        fn idle() { todo!("WFI, with interrupts masked") }
        fn wake(_: CpuId) { todo!("ICC_SGI1R_EL1") }
        fn doorbell() { todo!("HVC") }
        fn halt(_: HaltCode) -> ! { todo!() }
    }
}

/// What the kernel file's binary supplies, and each leaf calls on every CPU.
fn kernel_main<A: Arch>(record: &'static BootRecord, cpu: CpuId) -> ! {
    run::<Real<A>>(record, cpu, |_: &mut Kinds<Real<A>>, _| Ok(()))
}

#[test]
fn every_leaf_fits() {
    type Thread<B> = fn(Arc<B>, Arc<Roster>, Seat, &EntryState, &dyn Fn(CpuId, Stop) -> Next);
    let _: Thread<hvf::Hvf> = run_cpu;
    let _: [fn(&'static BootRecord, CpuId) -> !; 2] =
        [kernel_main::<x86::X86>, kernel_main::<arm64::Arm64>];
}
