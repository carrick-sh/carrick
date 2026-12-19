set pagination off
set print pretty off
set print elements 100
thread 3
frame function soft_siblings::run_production_c_fixture_diag_on
print *(0x7f6528013d40 as *const carrick_x86_cpl0_host::guest_ram::WindowDesc)
print *(0x7f6528013d70 as *const carrick_x86_cpl0_host::guest_ram::WindowDesc)
print *(0x7f6528013da0 as *const carrick_x86_cpl0_host::guest_ram::WindowDesc)
print *(0x7f6528013dd0 as *const carrick_x86_cpl0_host::guest_ram::WindowDesc)
print core::mem::size_of::<carrick_x86_cpl0_host::guest_ram::WindowDesc>()
