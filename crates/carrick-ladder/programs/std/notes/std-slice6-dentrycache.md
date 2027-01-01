Slice 6's `dentrycache` program (from `old`) lives in `../std-slice6-dentrycache.x86_64.tar.xz` and `../std-slice6-dentrycache.aarch64.tar.xz`. What we changed:

- **`dentrycache` targets `/etc` (with `passwd` as the lower image file) and `/var` (for a surviving lower `DT_DIR`)** instead of `/usr/lib` and `os-release`, matching `Image::Small`'s layout, runs with `Container::WithARootToWrite`, calls `SYS_utimensat` directly (so musl's `futimens` does not mask an `ENOSYS` by falling back to `utimes` on x86-64), and checks its cleanup calls.
