# /proc/self/maps guest image rows

The VM-free contract exercises guest `openat` and `read` against the ARM image
publication path. It compares exact rows in host setup, after root admission,
and in the fork child with its parent still alive. The fixture checks ELF text
and data permissions, the data file offset, the guest device and inode, and
anonymous BSS. It checks that the carrier entry trampoline is absent and that
vvar, vDSO, and the separate signal return page have their own labels. The file
layout and column meanings follow proc(5).

The guest image collection omits the backing reservations, patch islands,
clock stub, and privileged boot pages. Procfs consumes semantic VMAs and the
reservation owner's mappings. Its renderer assigns labels by VMA kind and
returns an empty view when image metadata is unavailable.

The separate `[sigreturn]` row records executable guest code. Moving that code
into the vDSO image is follow-up work. File identity for general dynamic
mappings, CPL0 run-root image publication, signed HVF verification, and a
native arm64 Docker differential are outside the current evidence. The registered `procmaps` guest probe checks
image metadata in a live parent and its child for the Docker differential.

No work metric is bound for this fixture, so the contract claims no structural budget.
