#!/bin/bash
# frames on the held delivery chains, from the newest ARM image
cd /var/lib/carrick-conductor/repo
OD=$(find $(rustc --print sysroot) -name llvm-objdump | head -1); ELF=$(ls -t target/debug/build/carrick-el1-image-*/out/el1-target/aarch64-unknown-none-softfloat/el1-image/carrick-el1 | head -1)
python3 ../lane/bin/frames.py $OD $ELF 'write_held|step_user_target|access_user_target|select_held|select_window|serve_step|3ipc3run|3ipc4pass|copy_events|5epoll|13epoll_harvest|deliver_owned|deliver_copyout|write_owned_output|write_owner_output|copy_signal_bytes|9authorize|8root_for|12ipc_transfer|serve_ipc_with|copy_vector_range|read_action|transfer_with_io|notify_epolls|6notify17|13notify_object' | sed -E 's/_ZN//; s/carrick_core2mm11transaction//; s/\$LT\$[^ ]*GT\$\$GT\$/<..>/' | cut -c1-150
