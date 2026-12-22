use carrick_wire::*; use std::mem::*;
fn main(){
    println!("BootRecord {} align {}  KernelNote {} align {}", size_of::<BootRecord>(), align_of::<BootRecord>(), size_of::<KernelNote>(), align_of::<KernelNote>());
    println!("offsets: ram_base {} slots {} trace {} crash {} platform {} seed {}", offset_of!(BootRecord, ram_base), offset_of!(BootRecord, slots), offset_of!(BootRecord, trace), offset_of!(BootRecord, crash), offset_of!(BootRecord, platform), offset_of!(BootRecord, seed));
    println!("Slot {}  Ring {} align {}  CpuRings {}  SlotTable {} = {:.2} MiB, cpus at {}", size_of::<Slot>(), size_of::<Ring>(), align_of::<Ring>(), size_of::<CpuRings>(), size_of::<SlotTable>(), size_of::<SlotTable>() as f64/1048576., offset_of!(SlotTable, cpus));
    println!("SlotId may name {} slots, the table has {SLOTS}: {} streams at 3 each", u16::MAX as usize + 1, SLOTS/3);
}
