set pagination off
set print pretty off
set print elements 100
thread 3
frame function soft_siblings::run_production_c_fixture_diag_on
print *(0x7fc3800136f0 as *const carrick_x86_cpl0_host::guest_ram::WindowDesc)
print *(0x7fc380013720 as *const carrick_x86_cpl0_host::guest_ram::WindowDesc)
print *(0x7fc380013750 as *const carrick_x86_cpl0_host::guest_ram::WindowDesc)
print *(0x7fc380013780 as *const carrick_x86_cpl0_host::guest_ram::WindowDesc)
