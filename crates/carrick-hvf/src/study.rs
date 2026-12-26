//! Only for the study of #4821, never for `main`: a guest with nothing but one loop, so nobody can be faster on this host.
#![allow(clippy::all, clippy::pedantic, clippy::restriction, missing_docs, unused_must_use, unreachable_pub, unsafe_op_in_unsafe_fn)]
use applevisor_sys::{hv_reg_t::*, hv_sys_reg_t::*, *};
use std::{
    ptr::null_mut,
    sync::{
        Barrier,
        atomic::{AtomicU32, AtomicU64, Ordering::*},
    },
    thread,
    time::{Duration, Instant},
};
pub static BEGAN: AtomicU64 = AtomicU64::new(0);
/// 0 is as today. Otherwise a class of `sys/qos.h`, for each CPU's thread.
pub static QUALITY: AtomicU32 = AtomicU32::new(0);
unsafe extern "C" {
    fn pthread_set_qos_class_self_np(class: u32, relative: i32) -> i32;
    fn sys_icache_invalidate(start: *mut libc::c_void, len: usize);
    fn mach_absolute_time() -> u64;
}
pub fn set_quality(class: u32) {
    if class != 0 {
        assert_eq!(unsafe { pthread_set_qos_class_self_np(class, 0) }, 0)
    }
}
pub fn quality() {
    set_quality(QUALITY.load(Relaxed))
}
/// Of the host, 24 MHz on an M4 for a program that asks this way.
pub fn ticks() -> u64 {
    unsafe { mach_absolute_time() }
}

const RAM: u64 = 0x4000_0000;
/// Code and tables. The memory to be touched comes behind them.
const HEAD: u64 = 8 << 20;
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Entries {
    Of4K,
    Of2M,
}
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Before {
    /// The last machine has just gone.
    Nothing,
    Sleep,
    Spin,
}
impl Before {
    pub fn does(self, long: Duration) {
        match self {
            Before::Nothing => {}
            Before::Sleep => thread::sleep(long),
            Before::Spin => {
                let begins = Instant::now();
                while begins.elapsed() < long {
                    std::hint::spin_loop()
                }
            }
        }
    }
}
#[derive(Clone, Copy, Debug)]
pub struct Bare {
    pub mib: u64,
    pub cpus: u64,
    /// The host's process has written to it before.
    pub host_first: bool,
    pub entries: Entries,
    pub before: Before,
    /// Each CPU takes every so-manieth 16 KiB, or a part of its own.
    pub woven: bool,
}
/// Nanoseconds by the guest's own counter, from the first CPU's start to the last one's end.
#[derive(Clone, Copy, Debug, Default)]
pub struct Took {
    /// A write to each 16 KiB, for the first time in the machine's life.
    pub first: f64,
    /// Once more.
    pub again: f64,
    /// A write to each 4 KiB.
    pub pages: f64,
    /// `DC ZVA` over all of it.
    pub clears: f64,
    pub exits: u64,
}
// x0 from, x1 to, x2 step. x9 and x10 are the counter before and after.
const STORES: [u32; 12] = [
    0xd5033fdf, // isb
    0xd53be049, // mrs x9, cntvct_el0
    0xf9000000, // str x0, [x0]
    0x8b020000, // add x0, x0, x2
    0xeb01001f, // cmp x0, x1
    0x54ffffa3, // b.lo str
    0xd5033b9f, // dsb ish
    0xd5033fdf, // isb
    0xd53be04a, // mrs x10, cntvct_el0
    0xd4000022, // hvc #1
    0x14000000, 0,
];
const ZEROS: [u32; 12] = [
    0xd5033fdf, 0xd53be049, 0xd50b7420, // dc zva, x0
    0x8b020000, 0xeb01001f, 0x54ffffa3, 0xd5033b9f, 0xd5033fdf, 0xd53be04a, 0xd4000022, 0x14000000, 0,
];
fn ok(what: &str, answer: hv_return_t) {
    assert_eq!(answer, 0, "{what}: {answer:#x}")
}
pub fn bare(asks: Bare) -> Took {
    let len = (HEAD + (asks.mib << 20)) as usize;
    unsafe {
        let host = libc::mmap(null_mut(), len, 3, libc::MAP_PRIVATE | libc::MAP_ANON, -1, 0).cast::<u8>();
        assert_ne!(host.cast(), libc::MAP_FAILED);
        host.cast::<[u32; 12]>().write(STORES);
        host.add(0x100).cast::<[u32; 12]>().write(ZEROS);
        sys_icache_invalidate(host.cast(), 0x1000);
        let table = |at: u64, n: u64, word: u64| host.add((at + n * 8) as usize).cast::<u64>().write(word);
        // Written, read and run by EL1, normal memory, inner shareable.
        const PAGE: u64 = 1 << 10 | 3 << 8;
        table(0x4000, 1, (RAM + 0x5000) | 3);
        for block in 0..(len as u64).div_ceil(2 << 20) {
            let at = RAM + (block << 21);
            if asks.entries == Entries::Of2M || block < 4 {
                table(0x5000, block, at | PAGE | 1);
                continue;
            }
            let list = (1 << 20) + (block << 12);
            table(0x5000, block, (RAM + list) | 3);
            (0..512).for_each(|n| table(list, n, (at + (n << 12)) | PAGE | 3))
        }
        if asks.host_first {
            (HEAD as usize..len).step_by(16384).for_each(|at| host.add(at).write_volatile(1))
        }
        ok("vm", hv_vm_create(null_mut()));
        ok("map", hv_vm_map(host.cast(), RAM, len, HV_MEMORY_READ | HV_MEMORY_WRITE | HV_MEMORY_EXEC));
        let all = Barrier::new(asks.cpus as usize);
        let exits = AtomicU64::new(0);
        let went: Vec<[(u64, u64); 4]> = thread::scope(|scope| {
            let cpus: Vec<_> = (0..asks.cpus)
                .map(|id| {
                    let (all, exits) = (&all, &exits);
                    scope.spawn(move || {
                        quality();
                        let (mut cpu, mut exit) = (0, null_mut::<hv_vcpu_exit_t>().cast_const());
                        ok("cpu", hv_vcpu_create(&mut cpu, &mut exit, null_mut()));
                        let set = |register, value| ok("register", hv_vcpu_set_reg(cpu, register, value));
                        let special = |register, value| ok("special", hv_vcpu_set_sys_reg(cpu, register, value));
                        special(MAIR_EL1, 0xff);
                        special(TCR_EL1, 25 | 1 << 8 | 1 << 10 | 3 << 12 | 1 << 23 | 2 << 32);
                        special(TTBR0_EL1, RAM + 0x4000);
                        special(SCTLR_EL1, 0x30d0_0800 | 1 | 1 << 2 | 1 << 12);
                        ok("offset", hv_vcpu_set_vtimer_offset(cpu, 0));
                        let part = (asks.mib << 20) / asks.cpus;
                        let begin = RAM + HEAD;
                        let mut run = |code: u64, step: u64, woven: bool| {
                            let (from, to, step) = if woven {
                                (begin + id * step, begin + (asks.mib << 20), step * asks.cpus)
                            } else {
                                (begin + id * part, begin + (id + 1) * part, step)
                            };
                            set(X0, from);
                            set(X1, to);
                            set(X2, step);
                            set(PC, RAM + code);
                            set(CPSR, 0x3c5);
                            all.wait();
                            ok("run", hv_vcpu_run(cpu));
                            exits.fetch_add(1, Relaxed);
                            assert_eq!((*exit).exception.syndrome >> 26, 0x16, "{:#x?}", (*exit).exception);
                            let mut at = [0; 2];
                            ok("x9", hv_vcpu_get_reg(cpu, X9, &mut at[0]));
                            ok("x10", hv_vcpu_get_reg(cpu, X10, &mut at[1]));
                            (at[0], at[1])
                        };
                        asks.before.does(Duration::from_millis(50));
                        let first = run(0, 16384, asks.woven);
                        let again = run(0, 16384, asks.woven);
                        let pages = run(0, 4096, false);
                        let clears = run(0x100, 64, false);
                        all.wait();
                        ok("cpu's end", hv_vcpu_destroy(cpu));
                        [first, again, pages, clears]
                    })
                })
                .collect();
            cpus.into_iter().map(|cpu| cpu.join().unwrap()).collect()
        });
        ok("vm's end", hv_vm_destroy());
        libc::munmap(host.cast(), len);
        let mut hz = 0u64;
        std::arch::asm!("mrs {}, cntfrq_el0", out(reg) hz);
        let took = |n: usize| {
            let from = went.iter().map(|cpu| cpu[n].0).min().unwrap();
            let to = went.iter().map(|cpu| cpu[n].1).max().unwrap();
            (to - from) as f64 * 1e9 / hz as f64
        };
        Took { first: took(0), again: took(1), pages: took(2), clears: took(3), exits: exits.load(Relaxed) }
    }
}
/// Whether this host has larger pages for whoever asks.
pub fn superpage() -> String {
    unsafe {
        let at = libc::mmap(null_mut(), 64 << 20, 3, libc::MAP_PRIVATE | libc::MAP_ANON, 2 << 16, 0);
        if at == libc::MAP_FAILED {
            return format!("no: {}", std::io::Error::last_os_error());
        }
        libc::munmap(at, 64 << 20);
        "yes".into()
    }
}
