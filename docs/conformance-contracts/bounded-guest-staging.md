# Bounded guest staging

The kernel.io.bounded-guest-staging contract covers the distinction between
the requested length and the temporary host storage used to service it.

Regular reads can return a short count. Readv also checks the count and
lengths of the imported vector. Receiving a record into a smaller temporary
buffer can discard its tail, so the ring reports an allocation refusal before
performing a message operation that exceeds its workspace.

An anonymous file is copied in chunks and the destination is published after
the copy. Its production `linkat` entry is exercised with a 2 MiB sparse file
while the test allocator requires at most 1 MiB of host allocations during the
operation. The ELF loader retains initialized bytes and describes the trailing
zero-fill with the mapping interval. Both ELF input formats exercise the real
image loader with a fixed, modest BSS and check the initialized byte count
separately from the mapping size.
