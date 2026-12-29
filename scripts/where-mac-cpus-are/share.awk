# How much of all that was seen stood in the wait of a lock. First what `nm -n` says of the kernel, then lines `KIND PLACE HOW-MANY`.
# Both write a kernel's address with 16 digits, so the order of the words is that of the numbers. No program's address is that long.
FNR == NR {
    if (open) { to[ranges] = $1 ""; open = 0 }
    if ($3 ~ /SpinLock.*4wait/) { from[++ranges] = $1 ""; open = 1 }
    next
}
$1 == "AT" || $1 == "LOOK" {
    all[$1] += $NF
    if (length($2) != 16) next
    for (n = 1; n <= ranges; n++) if ($2 "" >= from[n] && $2 "" < to[n]) waits[$1] += $NF
}
END {
    if (!ranges || !all["AT"] || !all["LOOK"]) { print "no measure: nothing was seen, or the kernel has no such lock"; exit 2 }
    printf "waiting for a lock: %.1f %% of %d looks, and %.1f %% of the %d places that dtrace saw\n", \
        100 * waits["LOOK"] / all["LOOK"], all["LOOK"], 100 * waits["AT"] / all["AT"], all["AT"]
}
