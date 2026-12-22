use carrick_wire::{record, Record, Cursor, bytes_of};
type Vector = [u8; 16];
record! {
    /// As `FXSAVE` lays it out.
    pub struct Legacy {
        pub control: u16, pub status: u16, pub tags: u8, pub _unused: u8, pub opcode: u16, pub instruction: u64, pub operand: u64,
        pub mxcsr: u32, pub mxcsr_mask: u32, pub x87: [Vector; 8], pub xmm: [Vector; 16], pub _free: [Vector; 6],
    }
    pub struct Header { pub present: u64, pub compacted: u64, pub _unused: [u64; 6], }
    /// x87, SSE and AVX, as `XSAVE` lays them out.
    pub struct Vectors { pub legacy: Legacy, pub header: Header, pub upper: [Vector; 16], }
}
#[repr(C, align(64))] pub struct Extra { vectors: Vectors, pub fs_base: u64, pub gs_base: u64 }
const _: () = assert!(size_of::<Vectors>() == 832 && core::mem::offset_of!(Vectors, legacy.mxcsr) == 24 && core::mem::offset_of!(Vectors, header) == 512 && core::mem::offset_of!(Vectors, upper) == 576);
fn main() { let name: [u32; 3] = Cursor::new(b"KVMKVMKVM\0\0\0").take().unwrap(); println!("{:x?} {}", name, size_of::<Extra>()); }
