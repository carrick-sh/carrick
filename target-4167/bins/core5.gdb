set pagination off
set print pretty off
set print elements 100
thread 3
frame function soft_siblings::run_production_c_fixture_diag_on
print (*ram.ptr.pointer).data.windows.ptr.pointer.data.data.value
print (*ram.ptr.pointer).data.windows.ptr.pointer.data.data.value.buf.inner.ptr.pointer.pointer
ptype carrick_x86_cpl0_host::guest_ram::WindowDesc
