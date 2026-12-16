//! Check the KVM build's CPL0 image budget report against the embedded images.
#![allow(clippy::expect_used)]

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[path = "../../carrick-el1-image/image_budget.rs"]
mod image_budget;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[allow(dead_code)]
#[path = "../cpl0_build.rs"]
mod cpl0_build;

/// #3005: the build-time budget report reads each image's loaded span and
/// its extent from the image itself. On the real embedded images the
/// extent is the ABI's supervisor extent and every image fits it; any
/// truncation, and a big-endian header, reads as `None`, never a panic.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[path = "../cpl0_budget.rs"]
mod cpl0_budget;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod budget_tests {
    use super::cpl0_budget::ImageBudget;

    const IMAGES: [(&str, &[u8]); 3] = [
        ("production", include_bytes!(env!("CARRICK_X86_CPL0_IMAGE"))),
        ("test", include_bytes!(env!("CARRICK_X86_CPL0_TEST_IMAGE"))),
        (
            "fixture",
            include_bytes!(env!("CARRICK_X86_CPL0_FIXTURE_IMAGE")),
        ),
    ];

    #[test]
    fn every_embedded_cpl0_image_reads_its_budget_from_its_own_extent_symbol() {
        for (name, image) in IMAGES {
            let budget = ImageBudget::of(image).expect(name);
            assert_eq!(
                budget.extent,
                carrick_el1_abi::X86_CPL0_SUPERVISOR_IMAGE_SIZE,
                "{name}"
            );
            assert!(
                0 < budget.loaded && budget.loaded <= budget.extent,
                "{name}: {budget:?}"
            );
        }
    }

    #[test]
    fn a_truncated_cpl0_image_reads_as_no_budget() {
        let (_, image) = IMAGES[0];
        // Every header prefix, then coarse steps through the tables.
        for len in (0..0x100).chain((0x100..image.len()).step_by(4093)) {
            assert_eq!(ImageBudget::of(&image[..len]), None, "prefix {len:#x}");
        }
    }

    #[test]
    fn a_big_endian_cpl0_image_reads_as_no_budget() {
        let mut big_endian = IMAGES[0].1.to_vec();
        big_endian[5] = 2;
        assert_eq!(ImageBudget::of(&big_endian), None);
    }

    /// The real production image with one 8-byte header field at `u64::MAX`.
    fn with_header_field_at_max(field: usize) -> Vec<u8> {
        let mut image = IMAGES[0].1.to_vec();
        image[field..field + 8].copy_from_slice(&u64::MAX.to_le_bytes());
        image
    }

    /// Program headers at `u64::MAX`: every offset sum is checked, so the
    /// read is `None`, not an overflow panic in the build script.
    #[test]
    fn cpl0_program_headers_at_the_end_of_the_address_space_read_as_no_budget() {
        assert_eq!(ImageBudget::of(&with_header_field_at_max(0x20)), None);
    }

    /// Section headers at `u64::MAX`, the same.
    #[test]
    fn cpl0_section_headers_at_the_end_of_the_address_space_read_as_no_budget() {
        assert_eq!(ImageBudget::of(&with_header_field_at_max(0x28)), None);
    }

    /// A minimal ELF64 image: one `PT_LOAD` of 0x300 bytes at 0x1000, a
    /// second program header left `PT_NULL`, and a symbol table whose one
    /// symbol is the extent end at 0x1800. `nul`
    /// ends the name inside its string table; `symtab_tail` adds bytes to
    /// the symbol table's declared size.
    fn synthetic_image(nul: bool, symtab_tail: u64) -> Vec<u8> {
        fn put(image: &mut [u8], at: usize, bytes: &[u8]) {
            image[at..at + bytes.len()].copy_from_slice(bytes);
        }
        let (phoff, symoff, stroff, shoff) = (64, 176, 224, 256);
        let mut names = vec![0];
        names.extend_from_slice(super::cpl0_budget::EXTENT_END_SYMBOL);
        if nul {
            names.push(0);
        }
        let mut image = vec![0_u8; shoff + 3 * 64];
        put(&mut image, 0, b"\x7fELF\x02\x01\x01");
        put(&mut image, 0x20, &(phoff as u64).to_le_bytes());
        put(&mut image, 0x28, &(shoff as u64).to_le_bytes());
        put(&mut image, 0x36, &56_u16.to_le_bytes());
        put(&mut image, 0x38, &2_u16.to_le_bytes());
        put(&mut image, 0x3a, &64_u16.to_le_bytes());
        put(&mut image, 0x3c, &3_u16.to_le_bytes());
        put(&mut image, phoff, &1_u32.to_le_bytes());
        put(&mut image, phoff + 0x10, &0x1000_u64.to_le_bytes());
        put(&mut image, phoff + 0x28, &0x300_u64.to_le_bytes());
        put(&mut image, symoff + 24, &1_u32.to_le_bytes());
        put(&mut image, symoff + 24 + 8, &0x1800_u64.to_le_bytes());
        put(&mut image, stroff, &names);
        let (symtab, strtab) = (shoff + 64, shoff + 128);
        put(&mut image, symtab + 4, &2_u32.to_le_bytes());
        put(&mut image, symtab + 0x18, &(symoff as u64).to_le_bytes());
        put(&mut image, symtab + 0x20, &(48 + symtab_tail).to_le_bytes());
        put(&mut image, symtab + 0x28, &2_u32.to_le_bytes());
        put(&mut image, symtab + 0x38, &24_u64.to_le_bytes());
        put(&mut image, strtab + 4, &3_u32.to_le_bytes());
        put(&mut image, strtab + 0x18, &(stroff as u64).to_le_bytes());
        put(
            &mut image,
            strtab + 0x20,
            &(names.len() as u64).to_le_bytes(),
        );
        image
    }

    #[test]
    fn a_well_formed_synthetic_image_reads_its_known_budget() {
        assert_eq!(
            ImageBudget::of(&synthetic_image(true, 0)),
            Some(ImageBudget {
                loaded: 0x300,
                extent: 0x800,
            })
        );
    }

    /// The whole symbol table is checked against its entry size: a declared
    /// size one byte past a whole number of entries is malformed (#3008).
    #[test]
    fn a_symbol_table_with_a_partial_entry_reads_as_no_budget() {
        assert_eq!(ImageBudget::of(&synthetic_image(true, 1)), None);
    }

    /// A symbol name that runs to the end of its string table without a
    /// NUL is not a name, even when its bytes spell the extent symbol.
    #[test]
    fn an_unterminated_extent_name_reads_as_no_budget() {
        assert_eq!(ImageBudget::of(&synthetic_image(false, 0)), None);
    }

    /// Each table is checked whole: a file cut one byte inside the last
    /// section header is malformed even though every field the reader
    /// uses from that header is still present.
    #[test]
    fn a_section_table_cut_inside_its_last_entry_reads_as_no_budget() {
        let image = synthetic_image(true, 0);
        assert_eq!(ImageBudget::of(&image[..image.len() - 1]), None);
    }

    /// The synthetic image with program header `index` made a `PT_LOAD`
    /// with this file offset, file size and memory size.
    fn with_load_segment(index: usize, offset: u64, filesz: u64, memsz: u64) -> Vec<u8> {
        let header = 64 + index * 56;
        let mut image = synthetic_image(true, 0);
        image[header..header + 4].copy_from_slice(&1_u32.to_le_bytes());
        for (at, value) in [(0x08, offset), (0x20, filesz), (0x28, memsz)] {
            image[header + at..header + at + 8].copy_from_slice(&value.to_le_bytes());
        }
        image
    }

    /// A load segment's file bytes must lie inside the file.
    #[test]
    fn a_load_segment_past_the_end_of_the_file_reads_as_no_budget() {
        let len = synthetic_image(true, 0).len() as u64;
        assert_eq!(ImageBudget::of(&with_load_segment(0, len, 1, 0x300)), None);
    }

    /// A load segment's file bytes must fit its memory size.
    #[test]
    fn a_load_segment_larger_in_the_file_than_in_memory_reads_as_no_budget() {
        assert_eq!(ImageBudget::of(&with_load_segment(0, 0, 0x10, 0x8)), None);
    }

    /// The same holds for an empty load segment beside a valid one: it adds
    /// nothing to the span, but its file bytes are still checked.
    #[test]
    fn an_empty_load_segment_with_file_bytes_reads_as_no_budget() {
        let known = ImageBudget {
            loaded: 0x300,
            extent: 0x800,
        };
        assert_eq!(ImageBudget::of(&with_load_segment(1, 0, 0, 0)), Some(known));
        assert_eq!(ImageBudget::of(&with_load_segment(1, 0, 1, 0)), None);
    }

    use super::{cpl0_build, image_budget};

    /// Build a synthetic ELF64 CPL0 image with exact `loaded` and `extent`
    /// spans (`base = 0x10_0000`, matching the real CPL0 supervisor base).
    fn synthetic_extent_image(loaded: u64, extent: u64) -> Vec<u8> {
        let base = 0x10_0000_u64;
        let mut image = synthetic_image(true, 0);
        let phoff = 64_usize;
        let symoff = phoff + 2 * 56;
        image[phoff + 0x10..phoff + 0x18].copy_from_slice(&base.to_le_bytes());
        image[phoff + 0x28..phoff + 0x30].copy_from_slice(&loaded.to_le_bytes());
        image[symoff + 24 + 8..symoff + 24 + 16].copy_from_slice(&(base + extent).to_le_bytes());
        image
    }

    /// Production-entry witness for #3405: drive `cpl0_build::build_images`
    /// end-to-end with a stubbed `cargo` and real `std::fs::{copy, read}` over
    /// synthetic CPL0 ELFs so deleting `report_budget(...)?`, discarding its
    /// error, or dropping `RUSTFLAGS` scrubbing fails the witness.
    #[test]
    fn cpl0_production_budget_entry_enforces_margin_and_extent() {
        use std::os::unix::fs::PermissionsExt;

        let extent = 4 * 1024 * 1024;
        let margin = image_budget::RING_IMAGE_MARGIN;
        let consumer = cpl0_build::Cpl0Consumer {
            shared_dir: "",
            test_image: true,
        };

        let run_build = |loaded: u64| -> Result<(), String> {
            let temp = tempfile::tempdir().expect("tempdir");
            let out = temp.path().join("out");
            let built_dir = out
                .join("cpl0-target")
                .join("x86_64-unknown-none")
                .join(cpl0_build::RING_IMAGE_PROFILE);
            std::fs::create_dir_all(&built_dir).expect("mkdir built_dir");

            let synthetic = synthetic_extent_image(loaded, extent);
            std::fs::write(built_dir.join("carrick-x86-cpl0"), &synthetic)
                .expect("write synthetic cpl0");
            std::fs::write(built_dir.join("carrick-x86-cpl0-fixture"), &synthetic)
                .expect("write synthetic cpl0 fixture");

            let fake_cargo = temp.path().join("fake-cargo");
            let env_log = temp.path().join("cargo.env");
            let script = format!(
                "#!/bin/sh\nset -eu\nprintf 'RUSTFLAGS=%s\\n' \"${{RUSTFLAGS:-}}\" > {}\n",
                env_log.display()
            );
            std::fs::write(&fake_cargo, script).expect("write fake cargo");
            let mut perms = std::fs::metadata(&fake_cargo).expect("meta").permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(&fake_cargo, perms).expect("chmod");

            let res = cpl0_build::build_images(
                &consumer,
                cpl0_build::Cpl0BuildEnv {
                    out,
                    cargo: fake_cargo.into_os_string(),
                    copy: std::fs::copy,
                    read: std::fs::read,
                },
            )
            .map_err(|e| e.to_string());

            let recorded = std::fs::read_to_string(&env_log).expect("read env log");
            assert_eq!(recorded, "RUSTFLAGS=\n", "CPL0 build must strip RUSTFLAGS");
            res
        };

        let cmd = cpl0_build::nested_image_build(
            std::ffi::OsStr::new("cargo"),
            std::path::Path::new("/tmp/cpl0-target"),
        );
        assert!(
            cmd.get_envs().any(|(k, v)| k == "RUSTFLAGS" && v.is_none()),
            "cpl0_build::nested_image_build must env_remove(RUSTFLAGS)"
        );

        run_build(extent - margin)
            .expect("image exactly at the 16 KiB margin must pass production build_images");

        let err = run_build(extent - margin + 1)
            .expect_err("image 1 byte inside margin must fail production build_images");
        assert!(
            err.contains("inside the 16384-byte margin"),
            "unexpected margin error: {err}"
        );

        let err =
            run_build(extent + 1).expect_err("image past extent must fail production build_images");
        assert!(
            err.contains("overlap the"),
            "unexpected overlap error: {err}"
        );
    }

    /// #4173: `[profile.el1-image]` inherits from `release`. When an outer host
    /// release test command exports `CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS=true`,
    /// `cpl0_build::nested_image_build` (and production `cpl0_build::build_images`)
    /// must scrub it so the bare-metal CPL0 ring image keeps its exact production
    /// bytes and sccache key.
    #[test]
    fn cpl0_nested_image_build_strips_release_debug_assertions() {
        use std::os::unix::fs::PermissionsExt;

        if std::env::var_os("CARRICK_CPL0_DA_SUBPROCESS").is_none() {
            let output = std::process::Command::new(std::env::current_exe().expect("current_exe"))
                .args([
                    "--exact",
                    "budget_tests::cpl0_nested_image_build_strips_release_debug_assertions",
                    "--nocapture",
                ])
                .env("CARRICK_CPL0_DA_SUBPROCESS", "1")
                .env("CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS", "true")
                .env("RUSTC_WRAPPER", "/keep/sccache")
                .output()
                .expect("spawn subprocess with CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS=true");
            assert!(
                output.status.success(),
                "subprocess witness failed:\nstdout:\n{}\nstderr:\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }

        let cmd = cpl0_build::nested_image_build(
            std::ffi::OsStr::new("cargo"),
            std::path::Path::new("/tmp/cpl0-target"),
        );
        assert!(
            cmd.get_envs()
                .any(|(k, v)| k == "CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS" && v.is_none()),
            "cpl0_build::nested_image_build must env_remove(CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS)"
        );

        let extent = 4 * 1024 * 1024;
        let margin = image_budget::RING_IMAGE_MARGIN;
        let temp = tempfile::tempdir().expect("tempdir");
        let out = temp.path().join("out");
        let built_dir = out
            .join("cpl0-target")
            .join("x86_64-unknown-none")
            .join(cpl0_build::RING_IMAGE_PROFILE);
        std::fs::create_dir_all(&built_dir).expect("mkdir built_dir");
        let synthetic = synthetic_extent_image(extent - margin, extent);
        std::fs::write(built_dir.join("carrick-x86-cpl0"), &synthetic).expect("write cpl0");
        std::fs::write(built_dir.join("carrick-x86-cpl0-fixture"), &synthetic)
            .expect("write fixture");

        let fake_cargo = temp.path().join("fake-cargo");
        let env_log = temp.path().join("cargo.env");
        let script = format!(
            "#!/bin/sh\nset -eu\n{{\n  printf 'CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS=%s\\n' \"${{CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS:-}}\"\n  printf 'RUSTC_WRAPPER=%s\\n' \"${{RUSTC_WRAPPER:-}}\"\n}} > {}\n",
            env_log.display()
        );
        std::fs::write(&fake_cargo, script).expect("write fake cargo");
        let mut perms = std::fs::metadata(&fake_cargo).expect("meta").permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&fake_cargo, perms).expect("chmod");

        let consumer = cpl0_build::Cpl0Consumer {
            shared_dir: "",
            test_image: true,
        };
        cpl0_build::build_images(
            &consumer,
            cpl0_build::Cpl0BuildEnv {
                out,
                cargo: fake_cargo.into_os_string(),
                copy: std::fs::copy,
                read: std::fs::read,
            },
        )
        .expect("build_images succeeds");

        let recorded = std::fs::read_to_string(&env_log).expect("read env log");
        assert!(
            recorded.contains("CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS=\n"),
            "CPL0 nested build must strip CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS, got:\n{recorded}"
        );
        assert!(
            recorded.contains("RUSTC_WRAPPER=/keep/sccache\n"),
            "CPL0 nested build must preserve RUSTC_WRAPPER, got:\n{recorded}"
        );
    }
}

/// Production-entry witness for #4085: the standalone `carrick-vmm-kvm` binary
/// refuses `run-elf` on every host and architecture without opening or mutating
/// its argument, and directs callers to `carrick run`.
#[test]
fn standalone_kvm_binary_refuses_run_elf_without_touching_its_input() {
    let temp = tempfile::tempdir().expect("tempdir");
    let marker = temp.path().join("untouched");
    std::fs::write(&marker, b"keep-me").expect("write marker");

    let output = std::process::Command::new(env!("CARGO_BIN_EXE_carrick-vmm-kvm"))
        .args(["run-elf"])
        .arg(&marker)
        .output()
        .expect("spawn carrick-vmm-kvm binary");

    assert_eq!(
        output.status.code(),
        Some(1),
        "standalone carrick-vmm-kvm must refuse with exit 1; stdout={:?} stderr={:?}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    assert!(
        output.stdout.is_empty(),
        "refusal must not write to stdout: {:?}",
        String::from_utf8_lossy(&output.stdout),
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("retired")
            && stderr.contains("carrick run")
            && stderr.contains("SoftAarch64"),
        "refusal stderr must name retirement, carrick run, and the current Linux aarch64 SoftAarch64 status: {stderr:?}",
    );
    assert_eq!(
        std::fs::read(&marker).expect("read marker after refusal"),
        b"keep-me",
        "refused invocation must leave input untouched",
    );
}
