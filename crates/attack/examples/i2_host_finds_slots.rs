// carrick, `link`: the host side needs the table that the guest sees.
use carrick_machine::*; use carrick_wire::*;
fn table(ram: &GuestRam, at: Gpa) -> &SlotTable {
    let bytes = ram.bytes(at, size_of::<SlotTable>() as u64).unwrap();
    bytes.slot_table()
}
fn main(){ let _: fn(&GuestRam, Gpa) -> &SlotTable = table; }
