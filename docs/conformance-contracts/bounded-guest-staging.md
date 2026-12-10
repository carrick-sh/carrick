# Bounded guest staging

The kernel.io.bounded-guest-staging contract covers the distinction between
the requested length and the temporary host storage used to service it.

Regular reads can return a short count. Readv also checks the count and
lengths of the imported vector. Socket operations keep the guest's logical
request separate from their bounded workspace. Stream operations can report
Linux short counts, while a queued datagram that fits the workspace is
delivered even when the guest buffer is larger.

An anonymous file is copied in chunks and the destination is published after
the copy. Its production `linkat` entry is exercised with a 1 TiB sparse file
while the test allocator requires at most 1 MiB of host allocations during the
operation. The host-file path seeks between data and hole boundaries, so work
follows populated extents rather than logical size. The ELF loader retains
initialized bytes and describes the trailing zero-fill with the mapping
interval, but rejects an initial extent large enough to drive unbounded
page-granular carrier work. Both ELF input formats exercise the real loader.
