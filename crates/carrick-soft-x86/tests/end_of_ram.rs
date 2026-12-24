//! An instruction reads as many bytes as the engine checks. Here its operand is the last that there is in RAM, and nothing
//! comes after it.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use carrick_machine::GuestRam;
use carrick_soft_x86::{
    ExtentRecord, ExtentTable, FrameGpa, LinearPlacement, OwnerGeneration, RootGpa, SoftCpu,
    SoftCpuExit, SoftMmuMemory, SoftVcpuSeat, reg,
};
use carrick_wire::Gpa;
use std::process::Command;

const RAM: u64 = 2 << 20;
const PAGE: u64 = 0x1000;
/// Where the program is, and the last page of RAM behind it. There is no page after that.
const CODE: u64 = 0x40_0000;
const DATA: u64 = CODE + PAGE;
const GEN: OwnerGeneration = OwnerGeneration::FIRST;

struct Memory {
    ram: GuestRam,
    place: LinearPlacement,
    extents: ExtentTable,
}
impl Memory {
    /// Nobody else has the host's page behind its RAM, and nobody can read it.
    fn new() -> Memory {
        let mut others = Vec::new();
        let ram = loop {
            let ram = GuestRam::new(Gpa(0), RAM).unwrap();
            let (host, len) = ram.mapping();
            // SAFETY: only an address, and nothing is mapped there or this fails.
            let behind = unsafe {
                libc::mmap(
                    host.as_ptr().wrapping_add(len as usize).cast(),
                    PAGE as usize,
                    libc::PROT_NONE,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED_NOREPLACE,
                    -1,
                    0,
                )
            };
            if behind != libc::MAP_FAILED {
                break ram;
            }
            // Something is there already. The next RAM gets another place, because this one stays until then.
            others.push(ram);
            assert!(others.len() < 100, "{}", std::io::Error::last_os_error());
        };
        let put = |at, value: u64| ram.bytes(Gpa(at), 8).unwrap().write(0, &value).unwrap();
        // Present, writable, and the program's.
        put(0x1000, 0x2000 | 7);
        put(0x2000, 0x3000 | 7);
        put(0x3000 + (CODE >> 21) * 8, 0x4000 | 7);
        put(0x4000, 0x5000 | 7);
        put(0x4008, (RAM - PAGE) | 7);
        let mut extents = ExtentTable::new();
        assert!(extents.install(ExtentRecord::new(FrameGpa::new(0), RAM, GEN)));
        let root = RootGpa::page_aligned(FrameGpa::new(0x1000)).unwrap();
        assert!(extents.set_root_generation(root, GEN));
        let (base, len) = ram.mapping();
        // SAFETY: `ram` stays as long as the placement does.
        let place = unsafe { LinearPlacement::with_x86_defaults(base.as_ptr().addr(), len) };
        Memory {
            ram,
            place: place.unwrap(),
            extents,
        }
    }
}
// SAFETY: it has the RAM, and only one thread uses it.
unsafe impl SoftMmuMemory for Memory {
    fn with_placement<R>(&self, f: impl FnOnce(&LinearPlacement) -> R) -> R {
        f(&self.place)
    }
    fn with_extents<R>(&self, f: impl FnOnce(&ExtentTable) -> R) -> R {
        f(&self.extents)
    }
    fn with_extents_mut<R>(&mut self, f: impl FnOnce(&mut ExtentTable) -> R) -> R {
        f(&mut self.extents)
    }
    fn is_seat_member(&self, seat: &SoftVcpuSeat) -> bool {
        self.extents.is_member(seat)
    }
}

/// `MOVSXD AX, [RBX]`. The operand has two bytes, though most forms of this instruction take four.
#[test]
fn movsxd_to_16_bits_reads_two_bytes() {
    // One byte more ends the whole process, so it has one of its own.
    const CHILD: &str = "CARRICK_END_OF_RAM";
    if std::env::var_os(CHILD).is_none() {
        let mut child = Command::new(std::env::current_exe().unwrap());
        child.args(["--exact", "movsxd_to_16_bits_reads_two_bytes"]);
        let end = child.env(CHILD, "1").output().unwrap();
        let said = String::from_utf8_lossy(&end.stdout);
        let ran = said.contains("1 passed");
        assert!(
            end.status.success() && ran,
            "it doesn't read two bytes: {}\n{said}",
            end.status
        );
        return;
    }
    let mut memory = Memory::new();
    // And then SYSCALL.
    let code = [0x66, 0x63, 0x03, 0x0f, 0x05];
    memory.ram.write(Gpa(0x5000), &[&code]).unwrap();
    memory.ram.write(Gpa(RAM - 2), &[&[0xfe, 0x8d]]).unwrap();
    let mut cpu = SoftCpu::new(&memory.extents).unwrap();
    let ctx = cpu.context_mut();
    (ctx.cr3, ctx.rip) = (0x1000, CODE);
    ctx.gpr[reg::RAX] = 0x1122_3344_5566_7788;
    ctx.gpr[reg::RBX] = DATA + PAGE - 2;
    let mut end = cpu.step_block(&mut memory).unwrap();
    while matches!(end, SoftCpuExit::Continue { .. }) {
        end = cpu.step_block(&mut memory).unwrap();
    }
    assert!(matches!(end, SoftCpuExit::Syscall { .. }), "{end:?}");
    let rax = cpu.context().gpr[reg::RAX];
    assert_eq!(rax, 0x1122_3344_5566_8dfe, "{rax:#x}");
}
