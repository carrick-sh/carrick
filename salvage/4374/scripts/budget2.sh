#!/bin/bash
# both kernel images' stack budgets, side by side
cd /var/lib/carrick-conductor/repo
cargo check -p carrick-el1-image > ../lane/logs/b-arm.log 2>&1; echo arm rc=$?
grep -E "EL1 stack|^error" -A6 ../lane/logs/b-arm.log | head -20
OD=$(find $(rustc --print sysroot) -name llvm-objdump | head -1)
new=$(find target -name carrick-el1 -path '*aarch64-unknown-none-softfloat*' -type f -printf '%T@ %p\n' | sort -rn | head -1 | cut -d' ' -f2)
python3 ../lane/bin/frames.py $OD $new "${1:-write_held|step_user_target|access_user_target|select_held|select_window|3ipc3run|3ipc4pass|deliver_owned|deliver_copyout|write_owner_output|access_owned|owner_output_turn|settle_copy_turn|editor_reserving|5epoll7deliver|5epoll6resume|resume_delivery|serve_with|5epoll6report|9authorize|8root_for}" | sed -E 's/_ZN[0-9]*//; s/\$LT\$[^ ]*GT\$\$GT\$/<..>/' | cut -c1-140
