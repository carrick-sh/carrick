//! Procfs image metadata survives fork. Compare stable facts across lanes;
//! raw VAs, inode numbers and filesystem device numbers are host-specific.

use conformance_probes::{report, run_bounded_bool_child};
use std::os::unix::fs::MetadataExt;

fn maps_match_image() -> bool {
    let exe = std::fs::read_link("/proc/self/exe").expect("read executable link");
    let metadata = std::fs::metadata("/proc/self/exe").expect("stat executable");
    let maps = std::fs::read_to_string("/proc/self/maps").expect("read maps");
    let device = format!(
        "{:02x}:{:02x}",
        libc::major(metadata.dev()),
        libc::minor(metadata.dev()),
    );
    let inode = metadata.ino();
    let mut text = false;
    let mut other_file_pages = false;
    let mut vdso = false;
    let mut vvar = false;
    for row in maps.lines() {
        let mut columns = row.split_whitespace();
        let (Some(_range), Some(perms), Some(offset), Some(dev), Some(ino)) = (
            columns.next(),
            columns.next(),
            columns.next(),
            columns.next(),
            columns.next(),
        ) else {
            panic!("malformed maps row");
        };
        match columns.next().unwrap_or("") {
            "[vdso]" => vdso |= perms == "r-xp",
            "[vvar]" => vvar |= perms == "r--p",
            path if exe.as_os_str() == path => {
                if dev != device || ino.parse::<u64>().ok() != Some(inode) {
                    return false;
                }
                text |= perms == "r-xp";
                other_file_pages |= u64::from_str_radix(offset, 16).is_ok_and(|n| n != 0);
            }
            name if name.starts_with("[carrick-") => return false,
            _ => {}
        }
    }
    text && other_file_pages && vdso && vvar
}

fn main() {
    report!(parent_image_rows = maps_match_image());
    // Keep the parent live while the child opens and reads its own proc view.
    let child = unsafe { run_bounded_bool_child(maps_match_image) };
    report!(child_image_rows = child);
}
