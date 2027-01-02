//! Inspection readers and the stdio service entry point for the standalone
//! service. Each reader is a child module here; the JSON layer lives one level up.
use super::*;
use std::fs;

#[path="x86_words.rs"] mod x86_words;
#[path="image_marks.rs"] pub(crate) mod image_marks;
#[path="packet_words.rs"] mod packet_words;
#[path="control_flow.rs"] pub(crate) mod control_flow;
#[path="instruction.rs"] mod instruction;
#[path="pe_observation.rs"] pub(crate) mod pe_observation;
#[path="elf_observation.rs"] pub(crate) mod elf_observation;
#[path="binary_observation.rs"] mod binary_observation;
#[path="image_png.rs"] mod image_png;
#[path="png_inflate.rs"] mod png_inflate;
#[path="image_mach.rs"] pub(crate) mod image_mach;
#[path="declared_records.rs"] mod declared_records;
#[path="field_records.rs"] mod field_records;
#[path="dex.rs"] mod dex;
#[path="model_artifact.rs"] mod model_artifact;
#[path="dotnet_evidence.rs"] pub(crate) mod dotnet_evidence;
#[path="js_evidence.rs"] pub(crate) mod js_evidence;
#[path="js_unpack.rs"] pub(crate) mod js_unpack;
#[path="managed_model.rs"] pub(crate) mod managed_model;
#[path="ml_graph.rs"] pub(crate) mod ml_graph;
#[path="incremental_digest.rs"] pub(crate) mod incremental_digest;
// The raw-DEFLATE inflater is shared: the JVM archive reader in `core/jvm`
// inflates its `.jar` members through `compression::inflate_capped`, so the
// module is crate-visible rather than private to this subtree.
#[path="compression.rs"] pub(crate) mod compression;
#[path="device.rs"] pub(crate) mod device;
#[path="subject_reports.rs"] mod subject_reports;
#[path="format_records.rs"] pub(crate) mod format_records;
#[path="function_starts.rs"] mod function_starts;
#[path="data_in_code.rs"] mod data_in_code;
#[path="dyld_info.rs"] mod dyld_info;
#[path="tls_directory.rs"] mod tls_directory;
#[path="dysymtab.rs"] mod dysymtab;
#[path="encryption_info.rs"] mod encryption_info;
#[path="source_version.rs"] mod source_version;
#[path="code_signature.rs"] mod code_signature;
#[path="linker_option.rs"] mod linker_option;
#[path="version_min.rs"] mod version_min;
#[path="indirect_symbols.rs"] mod indirect_symbols;
#[path="bound_import.rs"] mod bound_import;
#[path="twolevel_hints.rs"] mod twolevel_hints;
#[path="routines.rs"] mod routines;
#[path="debug_stamp.rs"] mod debug_stamp;
#[path="comment_section.rs"] mod comment_section;
#[path="interpreter.rs"] mod interpreter;
#[path="rich_header.rs"] mod rich_header;
#[path="eh_frame_hdr.rs"] mod eh_frame_hdr;
#[path="coff_symbols.rs"] mod coff_symbols;
#[path="dylib_version.rs"] mod dylib_version;
#[path="com_descriptor.rs"] mod com_descriptor;
#[path="pe_checksum.rs"] mod pe_checksum;
#[path="elf_abi.rs"] mod elf_abi;
#[path="pe_subsystem.rs"] mod pe_subsystem;
#[path="elf_machine.rs"] mod elf_machine;
#[path="rela_addend.rs"] mod rela_addend;
#[path="gnu_stack.rs"] mod gnu_stack;
#[path="coff_time.rs"] mod coff_time;
#[path="dt_flags.rs"] mod dt_flags;
#[path="build_id.rs"] mod build_id;
#[path="image_base.rs"] mod image_base;
#[path="pe_file_chars.rs"] mod pe_file_chars;
#[path="elf_sections.rs"] mod elf_sections;
#[path="fat_arch.rs"] mod fat_arch;
#[path="export_ordinal.rs"] mod export_ordinal;
#[path="pe_dll_chars.rs"] mod pe_dll_chars;
#[path="mach_flags.rs"] mod mach_flags;
#[path="elf_programs.rs"] mod elf_programs;
#[path="pe_sections.rs"] mod pe_sections;
#[path="pe_magic.rs"] mod pe_magic;
#[path="elf_class.rs"] mod elf_class;
#[path="pe_image_size.rs"] mod pe_image_size;
#[path="mach_filetype.rs"] mod mach_filetype;
#[path="pe_linker.rs"] mod pe_linker;
#[path="elf_flags.rs"] mod elf_flags;
#[path="mach_cpu.rs"] mod mach_cpu;
#[path="pe_alignment.rs"] mod pe_alignment;
#[path="pe_headers.rs"] mod pe_headers;
#[path="elf_version.rs"] mod elf_version;
#[path="mach_commands.rs"] mod mach_commands;
#[path="pe_stack.rs"] mod pe_stack;
#[path="pe_heap.rs"] mod pe_heap;
#[path="pe_entry.rs"] mod pe_entry;
#[path="elf_sizes.rs"] mod elf_sizes;
#[path="pe_directories.rs"] mod pe_directories;
#[path="pe_os.rs"] mod pe_os;
#[path="pe_image_version.rs"] mod pe_image_version;
#[path="pe_sub_version.rs"] mod pe_sub_version;
#[path="mach_subtype.rs"] mod mach_subtype;
#[path="pe_code_base.rs"] mod pe_code_base;
#[path="pe_code_size.rs"] mod pe_code_size;
#[path="pe_loader.rs"] mod pe_loader;
#[path="mach_reserved.rs"] mod mach_reserved;
#[path="pe_initialized.rs"] mod pe_initialized;
#[path="pe_uninitialized.rs"] mod pe_uninitialized;
#[path="elf_offsets.rs"] mod elf_offsets;
#[path="pe_win32.rs"] mod pe_win32;
#[path="coff_machine.rs"] mod coff_machine;
#[path="pe_base_data.rs"] mod pe_base_data;
#[path="dos_lfanew.rs"] mod dos_lfanew;
#[path="mach_magic.rs"] mod mach_magic;
#[path="pe_section_name.rs"] mod pe_section_name;
#[path="elf_program.rs"] mod elf_program;
#[path="pe_section_flags.rs"] mod pe_section_flags;
#[path="pe_export_dir.rs"] mod pe_export_dir;
#[path="pe_section_span.rs"] mod pe_section_span;
#[path="elf_section.rs"] mod elf_section;
#[path="pe_import_dir.rs"] mod pe_import_dir;
#[path="pe_reloc_dir.rs"] mod pe_reloc_dir;
#[path="pe_resource_dir.rs"] mod pe_resource_dir;
#[path="pe_exception_dir.rs"] mod pe_exception_dir;
#[path="pe_security_dir.rs"] mod pe_security_dir;
#[path="elf_section_span.rs"] mod elf_section_span;
#[path="pe_iat_dir.rs"] mod pe_iat_dir;
#[path="pe_delay_dir.rs"] mod pe_delay_dir;
#[path="pe_tls_dir.rs"] mod pe_tls_dir;
#[path="elf_program_span.rs"] mod elf_program_span;
#[path="pe_arch_dir.rs"] mod pe_arch_dir;
#[path="pe_gp_dir.rs"] mod pe_gp_dir;
#[path="pe_config_dir.rs"] mod pe_config_dir;
#[path="pe_bound_dir.rs"] mod pe_bound_dir;
#[path="elf_program_flags.rs"] mod elf_program_flags;
#[path="elf_section_flags.rs"] mod elf_section_flags;
#[path="pe_raw_ptr.rs"] mod pe_raw_ptr;
#[path="pe_lines.rs"] mod pe_lines;
#[path="pe_reloc_ptr.rs"] mod pe_reloc_ptr;
#[path="elf_program_align.rs"] mod elf_program_align;
#[path="elf_section_align.rs"] mod elf_section_align;
#[path="elf_section_link.rs"] mod elf_section_link;
#[path="elf_section_offset.rs"] mod elf_section_offset;
#[path="elf_entry_size.rs"] mod elf_entry_size;
#[path="elf_program_mem.rs"] mod elf_program_mem;
#[path="mach_segment.rs"] mod mach_segment;
#[path="mach_prot.rs"] mod mach_prot;
#[path="mach_sect_count.rs"] mod mach_sect_count;
#[path="elf_paddr.rs"] mod elf_paddr;
#[path="elf_sh_name.rs"] mod elf_sh_name;
#[path="mach_section.rs"] mod mach_section;
#[path="mach_uuid.rs"] mod mach_uuid;
#[path="mach_rpath.rs"] mod mach_rpath;
#[path="pe_reloc_block.rs"] mod pe_reloc_block;
#[path="mach_main.rs"] mod mach_main;
#[path="mach_dylinker.rs"] mod mach_dylinker;
#[path="mach_build.rs"] mod mach_build;
#[path="pe_coff_reloc.rs"] mod pe_coff_reloc;
#[path="mach_sect_align.rs"] mod mach_sect_align;
#[path="mach_sect_reloc.rs"] mod mach_sect_reloc;
#[path="mach_fixup.rs"] mod mach_fixup;
#[path="mach_export_trie.rs"] mod mach_export_trie;
#[path="pe_reloc_entry.rs"] mod pe_reloc_entry;
#[path="mach_reloc.rs"] mod mach_reloc;
#[path="elf_sym_info.rs"] mod elf_sym_info;
#[path="pe_export_name.rs"] mod pe_export_name;
#[path="elf_rel.rs"] mod elf_rel;
#[path="mach_reserved_sect.rs"] mod mach_reserved_sect;
#[path="mach_thread.rs"] mod mach_thread;
#[path="pe_import_meta.rs"] mod pe_import_meta;
#[path="pe_export_slot.rs"] mod pe_export_slot;
#[path="elf_sym_name.rs"] mod elf_sym_name;
#[path="mach_symtab.rs"] mod mach_symtab;
#[path="pe_resource_entry.rs"] mod pe_resource_entry;
#[path="pe_resource_data.rs"] mod pe_resource_data;
#[path="pe_line_entry.rs"] mod pe_line_entry;
#[path="elf_note.rs"] mod elf_note;
#[path="mach_nlist.rs"] mod mach_nlist;
#[path="elf_dyn_name.rs"] mod elf_dyn_name;
#[path="mach_sym_name.rs"] mod mach_sym_name;
#[path="pe_import_lookup.rs"] mod pe_import_lookup;
#[path="pe_bound_stamp.rs"] mod pe_bound_stamp;
#[path="pe_export_func.rs"] mod pe_export_func;
#[path="pe_tls_callback.rs"] mod pe_tls_callback;
#[path="pe_resource_string.rs"] mod pe_resource_string;
#[path="mach_sect_kind.rs"] mod mach_sect_kind;
#[path="pe_name_ordinal.rs"] mod pe_name_ordinal;
#[path="pe_unwind.rs"] mod pe_unwind;
#[path="elf_needed.rs"] mod elf_needed;
#[path="mach_sub.rs"] mod mach_sub;
#[path="elf_soname.rs"] mod elf_soname;
#[path="elf_runpath.rs"] mod elf_runpath;
#[path="pe_cert.rs"] mod pe_cert;
#[path="pe_delay_stamp.rs"] mod pe_delay_stamp;
#[path="elf_init.rs"] mod elf_init;
#[path="elf_fini.rs"] mod elf_fini;
#[path="pe_tls_index.rs"] mod pe_tls_index;
#[path="mach_env.rs"] mod mach_env;
#[path="symbol_versions.rs"] mod symbol_versions;
#[path="journal_record.rs"] mod journal_record;
#[path="trace_listing.rs"] mod trace_listing;
#[path="code_cache.rs"] mod code_cache;
#[path="rust_audit.rs"] mod rust_audit;
#[path="apple_crash.rs"] mod apple_crash;
#[path="package_metadata.rs"] mod package_metadata;
#[path="swift_symbol.rs"] mod swift_symbol;
#[path="api_contract.rs"] mod api_contract;
#[path="core_image.rs"] mod core_image;
#[path="nupkg_listing.rs"] mod nupkg_listing;
#[path="vsix_package.rs"] mod vsix_package;
#[path="fuse_bytes.rs"] mod fuse_bytes;
#[path="module_info.rs"] mod module_info;
#[path="il2cpp_header.rs"] mod il2cpp_header;
#[path="volume_header.rs"] mod volume_header;
#[path="debug_name.rs"] mod debug_name;
#[path="asset_header.rs"] mod asset_header;
#[path="nvram_entry.rs"] mod nvram_entry;
#[path="keyed_marker.rs"] mod keyed_marker;
#[path="wasm_section.rs"] mod wasm_section;
#[path="msf_header.rs"] mod msf_header;
#[path="archive_member.rs"] mod archive_member;
#[path="rsds_path.rs"] mod rsds_path;
#[path="export_name.rs"] mod export_name;
#[path="section_text.rs"] mod section_text;
#[path="import_library.rs"] mod import_library;
#[path="reloc_block.rs"] mod reloc_block;
#[path="rich_mark.rs"] mod rich_mark;
#[path="cab_header.rs"] mod cab_header;
#[path="font_sfnt.rs"] mod font_sfnt;
#[path="gzip_header.rs"] mod gzip_header;
#[path="tar_member.rs"] mod tar_member;
#[path="zstd_frame.rs"] mod zstd_frame;
#[path="ole_header.rs"] mod ole_header;
#[path="bzip2_header.rs"] mod bzip2_header;
#[path="xz_header.rs"] mod xz_header;
#[path="wav_header.rs"] mod wav_header;
#[path="bmp_header.rs"] mod bmp_header;
#[path="ogg_page.rs"] mod ogg_page;
#[path="gif_header.rs"] mod gif_header;
#[path="jpeg_marker.rs"] mod jpeg_marker;
#[path="flac_header.rs"] mod flac_header;
#[path="seven_zip.rs"] mod seven_zip;
#[path="id3_header.rs"] mod id3_header;
#[path="png_ihdr.rs"] mod png_ihdr;
#[path="midi_header.rs"] mod midi_header;
#[path="webp_header.rs"] mod webp_header;
#[path="psd_header.rs"] mod psd_header;
#[path="tiff_header.rs"] mod tiff_header;
#[path="avi_header.rs"] mod avi_header;
#[path="cpio_header.rs"] mod cpio_header;
#[path="crx_header.rs"] mod crx_header;
#[path="icc_header.rs"] mod icc_header;
#[path="woff_header.rs"] mod woff_header;
#[path="rpm_header.rs"] mod rpm_header;
#[path="woff2_header.rs"] mod woff2_header;
#[path="squash_magic.rs"] mod squash_magic;
#[path="xar_header.rs"] mod xar_header;
#[path="arj_header.rs"] mod arj_header;
#[path="lzh_header.rs"] mod lzh_header;
#[path="iso_header.rs"] mod iso_header;
#[path="sit_header.rs"] mod sit_header;
#[path="zoo_header.rs"] mod zoo_header;
#[path="hqx_header.rs"] mod hqx_header;
#[path="pack_header.rs"] mod pack_header;
#[path="ext_magic.rs"] mod ext_magic;
#[path="qcow_header.rs"] mod qcow_header;
#[path="vhd_header.rs"] mod vhd_header;
#[path="vhdx_header.rs"] mod vhdx_header;
#[path="udf_header.rs"] mod udf_header;
#[path="ntfs_boot.rs"] mod ntfs_boot;
#[path="btrfs_magic.rs"] mod btrfs_magic;
#[path="xfs_magic.rs"] mod xfs_magic;
#[path="apfs_magic.rs"] mod apfs_magic;
#[path="f2fs_magic.rs"] mod f2fs_magic;
#[path="hfs_magic.rs"] mod hfs_magic;
#[path="luks_header.rs"] mod luks_header;
#[path="reiser_magic.rs"] mod reiser_magic;
#[path="lvm_label.rs"] mod lvm_label;
#[path="fat32_type.rs"] mod fat32_type;
#[path="swap_magic.rs"] mod swap_magic;
#[path="jfs_magic.rs"] mod jfs_magic;
#[path="exfat_type.rs"] mod exfat_type;
#[path="gpt_header.rs"] mod gpt_header;
#[path="mbr_signature.rs"] mod mbr_signature;
#[path="ocfs_magic.rs"] mod ocfs_magic;
#[path="nilfs_magic.rs"] mod nilfs_magic;
#[path="minix_magic.rs"] mod minix_magic;
#[path="romfs_magic.rs"] mod romfs_magic;
#[path="cram_magic.rs"] mod cram_magic;
#[path="befs_magic.rs"] mod befs_magic;
#[path="erofs_magic.rs"] mod erofs_magic;
#[path="hpfs_magic.rs"] mod hpfs_magic;
#[path="xiafs_magic.rs"] mod xiafs_magic;
#[path="vxfs_magic.rs"] mod vxfs_magic;
#[path="affs_magic.rs"] mod affs_magic;
#[path="sysv_magic.rs"] mod sysv_magic;
#[path="ubifs_magic.rs"] mod ubifs_magic;
#[path="jffs2_magic.rs"] mod jffs2_magic;
#[path="zonefs_magic.rs"] mod zonefs_magic;
#[path="logfs_magic.rs"] mod logfs_magic;
#[path="omfs_magic.rs"] mod omfs_magic;
#[path="bfs_magic.rs"] mod bfs_magic;
#[path="gfs2_magic.rs"] mod gfs2_magic;
#[path="qnx6_magic.rs"] mod qnx6_magic;
#[path="efs_magic.rs"] mod efs_magic;
#[path="apm_header.rs"] mod apm_header;
#[path="hs_header.rs"] mod hs_header;
#[path="fat16_type.rs"] mod fat16_type;
#[path="sun_label.rs"] mod sun_label;
#[path="ufs_magic.rs"] mod ufs_magic;
#[path="bsd_label.rs"] mod bsd_label;
#[path="lz4_frame.rs"] mod lz4_frame;
#[path="ar_magic.rs"] mod ar_magic;
#[path="rar_header.rs"] mod rar_header;
#[path="compress_magic.rs"] mod compress_magic;
#[path="lha_header.rs"] mod lha_header;
#[path="ace_header.rs"] mod ace_header;
#[path="sqlite_header.rs"] mod sqlite_header;
#[path="lzip_header.rs"] mod lzip_header;
#[path="pcap_header.rs"] mod pcap_header;
#[path="pcapng_header.rs"] mod pcapng_header;
#[path="lzop_header.rs"] mod lzop_header;
#[path="snappy_header.rs"] mod snappy_header;
#[path="webm_header.rs"] mod webm_header;
#[path="pdf_header.rs"] mod pdf_header;
#[path="flv_header.rs"] mod flv_header;
#[path="swf_header.rs"] mod swf_header;
#[path="asf_header.rs"] mod asf_header;
#[path="mp4_header.rs"] mod mp4_header;
#[path="stdio_service.rs"] pub(crate) mod stdio_service;
// The symbolic-execution constraint solver: it reads the emulator's own
// decode and answers which input reaches a branch.
#[path="solve/mod.rs"] pub(crate) mod solve;
#[path="release_identity.rs"] pub(crate) mod release_identity;
#[path="target_error.rs"] pub(crate) mod target_error;
#[path="provider_preferences.rs"] pub(crate) mod provider_preferences;
#[path="registrations.rs"] pub(crate) mod registrations;

pub(super) fn serve_local() -> Result<()> {
    stdio_service::serve()
}

#[derive(Clone)]
pub(crate) struct LoadRegion {
    pub offset: u64,
    pub address: u64,
    pub file_size: u64,
    pub memory_size: u64,
    pub executable: bool,
}

#[derive(Clone)]
pub(crate) struct LoadSymbol {
    pub name_display: String,
    pub value: u64,
    pub size: u64,
    pub kind: &'static str,
}

pub(crate) struct MappedImage {
    pub regions: Vec<LoadRegion>,
    pub mappings_complete: bool,
}

pub(crate) struct SymbolInventory {
    pub symbols: Vec<LoadSymbol>,
    pub refusal: Option<String>,
    pub coverage: String,
}

fn load_region(region: control_flow::Region) -> LoadRegion {
    LoadRegion {
        offset: region.offset,
        address: region.address,
        file_size: region.file_size,
        memory_size: region.memory_size,
        executable: region.executable,
    }
}

pub(crate) fn elf_regions(
    bytes: &[u8], complete: bool, total: u64, cancelled: &impl Fn() -> bool,
) -> Result<MappedImage> {
    let observed = elf_observation::observe_with_cancel(bytes, complete, total, cancelled)?;
    Ok(MappedImage {
        regions: observed.regions.into_iter().map(load_region).collect(),
        mappings_complete: observed.mappings_complete,
    })
}

pub(crate) fn pe_regions(
    bytes: &[u8], complete: bool, total: u64, cancelled: &impl Fn() -> bool,
) -> Result<MappedImage> {
    let observed = pe_observation::observe_with_cancel(bytes, complete, total, cancelled)?;
    Ok(MappedImage {
        regions: observed.regions.into_iter().map(load_region).collect(),
        mappings_complete: observed.mappings_complete,
    })
}

pub(crate) fn image_symbols(bytes: &[u8]) -> SymbolInventory {
    if bytes.starts_with(b"\x7fELF") {
        return elf_symbol_inventory(bytes);
    }
    if bytes.starts_with(b"MZ") {
        return pe_export_symbols(bytes);
    }
    if image_mach::recognized(bytes) {
        return SymbolInventory {
            symbols: Vec::new(),
            refusal: Some("Mach-O symbol and export names are not enumerated in this session. The listing is partial.".into()),
            coverage: "Mach-O symbol and export names are not enumerated in this session. The listing is partial. Segment starts stay navigable, and inspect_macho reads the load commands.".into(),
        };
    }
    SymbolInventory {
        symbols: Vec::new(),
        refusal: None,
        coverage: "This image has no symbol or export table this session can read.".into(),
    }
}

pub(crate) fn macho_recognized(bytes: &[u8]) -> bool {
    image_mach::recognized(bytes)
}

/// One Mach-O scan. Returns file-backed segment starts as (virtual address, file offset, file size).
pub(crate) fn macho_file_segments(bytes: &[u8]) -> Vec<(u64, u64, u64)> {
    let Some(report) = image_mach::map_address(bytes, 0) else {
        return Vec::new();
    };
    let mut segments = Vec::new();
    for line in report.lines() {
        let Some(marker) = line.find(" vm 0x") else { continue };
        let rest = &line[marker + " vm 0x".len()..];
        let Some((vm, rest)) = rest.split_once(" file 0x") else { continue };
        let Some((file, rest)) = rest.split_once("+0x") else { continue };
        let size = rest.split_whitespace().next().unwrap_or("");
        let Ok(vm) = u64::from_str_radix(vm, 16) else { continue };
        let Ok(file) = u64::from_str_radix(file, 16) else { continue };
        let Ok(size) = u64::from_str_radix(size, 16) else { continue };
        segments.push((vm, file, size));
    }
    segments
}

fn elf_symbol_inventory(bytes: &[u8]) -> SymbolInventory {
    let specialized = control_flow::elf_function_symbols(bytes);
    let mut refusal = specialized.refusal.map(str::to_string);
    let mut symbols = Vec::new();
    let mut coverage = String::from("ELF named symbols from the section headers that fit in the examined bytes.");
    if let Err(reason) = append_elf_symbols(bytes, &mut symbols, &mut refusal) {
        if refusal.is_none() {
            refusal = Some(reason.clone());
        }
        coverage.push(' ');
        coverage.push_str(&reason);
    }
    if symbols.is_empty() {
        for symbol in specialized.symbols {
            push_symbol(&mut symbols, &mut refusal, LoadSymbol {
                name_display: symbol.name_display,
                value: symbol.value,
                size: symbol.size,
                kind: "function",
            });
        }
        if !symbols.is_empty() {
            coverage.push_str(" Names fell back to AArch64 function symbols.");
        }
    }
    attach_partial_reason(&mut coverage, &refusal);
    SymbolInventory { symbols, refusal, coverage }
}

fn attach_partial_reason(coverage: &mut String, refusal: &Option<String>) {
    let Some(reason) = refusal else { return };
    if !coverage.contains(reason.as_str()) {
        coverage.push(' ');
        coverage.push_str(reason);
    }
    if !coverage.to_ascii_lowercase().contains("partial") {
        coverage.push_str(" The listing is partial.");
    }
}

fn append_elf_symbols(bytes: &[u8], symbols: &mut Vec<LoadSymbol>, refusal: &mut Option<String>) -> std::result::Result<(), String> {
    if bytes.len() < 52 {
        return Err("ELF header is shorter than the class-independent fields.".into());
    }
    let little = match bytes[5] {
        1 => true,
        2 => false,
        _ => return Err("ELF data encoding is not little-endian or big-endian.".into()),
    };
    let (wide, header) = match bytes[4] {
        1 => (false, 52usize),
        2 => (true, 64usize),
        _ => return Err("ELF class is not 32-bit or 64-bit.".into()),
    };
    if bytes.len() < header {
        return Err("ELF header is truncated.".into());
    }
    let shoff = elf_word(bytes, if wide { 40 } else { 32 }, if wide { 8 } else { 4 }, little)?;
    let shentsize = usize::try_from(elf_word(bytes, if wide { 58 } else { 46 }, 2, little)?)
        .map_err(|_| "ELF section header size does not fit".to_string())?;
    let shnum = usize::try_from(elf_word(bytes, if wide { 60 } else { 48 }, 2, little)?)
        .map_err(|_| "ELF section count does not fit".to_string())?;
    if shoff == 0 || shnum == 0 || shentsize < 40 {
        return Err("ELF section headers are absent, so symbols were not enumerated.".into());
    }
    let expected = if wide { 64 } else { 40 };
    if shentsize != expected {
        return Err("ELF section header size does not match the class.".into());
    }
    let listed = shnum.min(4096);
    if shnum > listed {
        *refusal = Some(format!("ELF section count {shnum} exceeds 4096. Later sections were not scanned."));
    }
    let table = usize::try_from(shoff).map_err(|_| "ELF section offset does not fit".to_string())?;
    let mut sections = Vec::new();
    for index in 0..listed {
        let at = table.checked_add(index.checked_mul(shentsize).ok_or("ELF section index overflow")?).ok_or("ELF section table overflow")?;
        if at.checked_add(shentsize).map(|end| end > bytes.len()).unwrap_or(true) {
            *refusal = Some("ELF section headers run past the examined bytes.".into());
            break;
        }
        let kind = elf_word(bytes, at + 4, 4, little)? as u32;
        let offset = elf_word(bytes, at + if wide { 24 } else { 16 }, if wide { 8 } else { 4 }, little)?;
        let size = elf_word(bytes, at + if wide { 32 } else { 20 }, if wide { 8 } else { 4 }, little)?;
        let link = usize::try_from(elf_word(bytes, at + if wide { 40 } else { 24 }, 4, little)?)
            .map_err(|_| "ELF section link does not fit".to_string())?;
        let entsize = elf_word(bytes, at + if wide { 56 } else { 36 }, if wide { 8 } else { 4 }, little)?;
        sections.push((kind, offset, size, link, entsize));
    }
    let step = if wide { 24u64 } else { 16 };
    for &(kind, offset, size, link, entsize) in &sections {
        if !matches!(kind, 2 | 11) {
            continue;
        }
        if entsize != step || size % step != 0 {
            *refusal = Some("An ELF symbol table entry size does not match the class, so that table was not enumerated.".into());
            continue;
        }
        let Some(&(3, string_offset, string_size, _, _)) = sections.get(link) else {
            *refusal = Some("An ELF symbol table string link was not a string table, so that table was not enumerated.".into());
            continue;
        };
        let Some(strings) = slice_at(bytes, string_offset, string_size) else {
            *refusal = Some("An ELF string table was outside the examined bytes.".into());
            continue;
        };
        let count = usize::try_from(size / step).unwrap_or(usize::MAX);
        let scan = count.min(16_384);
        if count > scan {
            *refusal = Some(format!("ELF symbol table declares {count} entries. Scanning stopped at {scan}."));
        }
        for index in 0..scan {
            if symbols.len() >= 16_384 {
                *refusal = Some("Symbol listing stopped at 16384 names.".into());
                return Ok(());
            }
            let at = offset.checked_add((index as u64).checked_mul(step).ok_or("ELF symbol index overflow")?).ok_or("ELF symbol offset overflow")?;
            let Some(entry) = slice_at(bytes, at, step) else {
                *refusal = Some("An ELF symbol entry was outside the examined bytes, so later entries were not enumerated.".into());
                break;
            };
            let name_off = u32::from_le_bytes(if little {
                [entry[0], entry[1], entry[2], entry[3]]
            } else {
                [entry[3], entry[2], entry[1], entry[0]]
            }) as usize;
            let (info, shndx, value, sym_size) = if wide {
                let info = entry[4];
                let shndx = if little { u16::from_le_bytes([entry[6], entry[7]]) } else { u16::from_be_bytes([entry[6], entry[7]]) };
                let value = read_endian(&entry[8..16], little);
                let sym_size = read_endian(&entry[16..24], little);
                (info, shndx, value, sym_size)
            } else {
                let value = read_endian(&entry[4..8], little);
                let sym_size = read_endian(&entry[8..12], little);
                let info = entry[12];
                let shndx = if little { u16::from_le_bytes([entry[14], entry[15]]) } else { u16::from_be_bytes([entry[14], entry[15]]) };
                (info, shndx, value, sym_size)
            };
            let symbol_type = info & 0xf;
            if matches!(symbol_type, 3 | 4) || name_off == 0 {
                continue;
            }
            if name_off >= strings.len() {
                note_partial(refusal, "An ELF symbol name offset was outside the string table, so that name was not listed. The listing is partial.");
                continue;
            }
            let Some((name, truncated)) = c_name(strings, name_off) else { continue };
            if truncated {
                note_partial(refusal, "An ELF symbol name exceeded 256 bytes and was shortened. The listing is partial.");
            }
            let kind = if shndx == 0 { "external" } else if symbol_type == 2 { "function" } else if symbol_type == 1 { "object" } else { "symbol" };
            push_symbol(symbols, refusal, LoadSymbol { name_display: name, value, size: sym_size, kind });
        }
    }
    Ok(())
}

fn pe_export_symbols(bytes: &[u8]) -> SymbolInventory {
    let mut refusal = None;
    let mut symbols = Vec::new();
    let mut coverage = match append_pe_exports(bytes, &mut symbols, &mut refusal) {
        Ok(()) => "PE export names. Values are relative virtual addresses, not file offsets.".into(),
        Err(reason) => format!("PE exports were not listed. {reason}"),
    };
    attach_partial_reason(&mut coverage, &refusal);
    SymbolInventory { symbols, refusal, coverage }
}

fn append_pe_exports(bytes: &[u8], symbols: &mut Vec<LoadSymbol>, refusal: &mut Option<String>) -> std::result::Result<(), String> {
    if bytes.len() < 0x40 || &bytes[..2] != b"MZ" {
        return Err("Not a PE image.".into());
    }
    let lfanew = u32::from_le_bytes(bytes[0x3c..0x40].try_into().unwrap()) as usize;
    let pe = bytes.get(lfanew..).ok_or("PE header is outside the examined bytes")?;
    if pe.len() < 24 || &pe[..4] != b"PE\0\0" {
        return Err("PE signature is missing.".into());
    }
    let sections = u16::from_le_bytes([pe[6], pe[7]]) as usize;
    let optional = u16::from_le_bytes([pe[20], pe[21]]) as usize;
    let magic = u16::from_le_bytes(pe.get(24..26).ok_or("Optional header is truncated")?.try_into().unwrap());
    let (data_at, wide) = match magic {
        0x10b => (96usize, false),
        0x20b => (112usize, true),
        _ => return Err("Optional header magic is not PE32 or PE32+.".into()),
    };
    let _ = wide;
    let opt = pe.get(24..24 + optional).ok_or("Optional header is truncated")?;
    if opt.len() < data_at + 8 {
        return Err("Data directories are outside the optional header.".into());
    }
    let export_rva = u32::from_le_bytes(opt[data_at..data_at + 4].try_into().unwrap());
    let export_size = u32::from_le_bytes(opt[data_at + 4..data_at + 8].try_into().unwrap());
    if export_rva == 0 || export_size < 40 {
        return Err("Export directory is absent.".into());
    }
    let export_start = u64::from(export_rva);
    let export_end = export_start.checked_add(u64::from(export_size)).ok_or("Export directory range overflow")?;
    let section_table = 24 + optional;
    let mut mapped = Vec::new();
    let section_count = sections.min(96);
    if sections > section_count {
        *refusal = Some(format!("PE section count {sections} exceeds 96. Later sections were not used to map exports."));
    }
    for index in 0..section_count {
        let at = section_table.checked_add(index.checked_mul(40).ok_or("PE section index overflow")?).ok_or("PE section table overflow")?;
        let row = pe.get(at..at.checked_add(40).ok_or("PE section row overflow")?).ok_or("Section table is truncated")?;
        let virtual_size = u32::from_le_bytes(row[8..12].try_into().unwrap()) as u64;
        let rva = u32::from_le_bytes(row[12..16].try_into().unwrap()) as u64;
        let raw_size = u32::from_le_bytes(row[16..20].try_into().unwrap()) as u64;
        let raw = u32::from_le_bytes(row[20..24].try_into().unwrap()) as u64;
        mapped.push((rva, virtual_size.max(raw_size), raw, raw_size));
    }
    let dir = rva_bytes(bytes, &mapped, export_rva as u64, 40).ok_or("Export directory is outside the examined sections")?;
    let base = u32::from_le_bytes(dir[16..20].try_into().unwrap());
    let functions = u32::from_le_bytes(dir[20..24].try_into().unwrap());
    let names = u32::from_le_bytes(dir[24..28].try_into().unwrap());
    let fn_rva = u32::from_le_bytes(dir[28..32].try_into().unwrap()) as u64;
    let name_rva = u32::from_le_bytes(dir[32..36].try_into().unwrap()) as u64;
    let ord_rva = u32::from_le_bytes(dir[36..40].try_into().unwrap()) as u64;
    let listed = (names as usize).min(16_384);
    if names as usize > listed {
        *refusal = Some(format!("PE export name count {names} exceeds 16384. Later names were not listed."));
    }
    for index in 0..listed {
        let Some(ord_at) = (index as u64).checked_mul(2).and_then(|delta| ord_rva.checked_add(delta)) else {
            note_partial(refusal, "A PE export ordinal offset overflowed, so later names were not listed. The listing is partial.");
            break;
        };
        let Some(ord_bytes) = rva_bytes(bytes, &mapped, ord_at, 2) else {
            note_partial(refusal, "A PE export ordinal was outside the examined sections, so that export was not published. The listing is partial.");
            continue;
        };
        let ordinal = u64::from(u16::from_le_bytes([ord_bytes[0], ord_bytes[1]]));
        if ordinal >= u64::from(functions) {
            note_partial(refusal, "A PE export ordinal was outside the function table, so that export was not published. The listing is partial.");
            continue;
        }
        let Some(name_slot) = (index as u64).checked_mul(4).and_then(|delta| name_rva.checked_add(delta)) else {
            note_partial(refusal, "A PE export name-pointer offset overflowed, so later names were not listed. The listing is partial.");
            break;
        };
        let Some(name_ptr_bytes) = rva_bytes(bytes, &mapped, name_slot, 4) else {
            note_partial(refusal, "A PE export name pointer was outside the examined sections, so that name was not listed. The listing is partial.");
            continue;
        };
        let name_ptr = u64::from(u32::from_le_bytes([name_ptr_bytes[0], name_ptr_bytes[1], name_ptr_bytes[2], name_ptr_bytes[3]]));
        let Some((name, truncated)) = rva_c_string(bytes, &mapped, name_ptr) else {
            note_partial(refusal, "A PE export name pointer did not address a name in the examined sections, so that name was not listed. The listing is partial.");
            continue;
        };
        if truncated {
            note_partial(refusal, "A PE export name exceeded 256 bytes and was shortened. The listing is partial.");
        }
        let Some(slot) = ordinal.checked_mul(4).and_then(|delta| fn_rva.checked_add(delta)) else {
            note_partial(refusal, "A PE export address-table index overflowed, so that export was not published. The listing is partial.");
            continue;
        };
        let Some(raw) = rva_bytes(bytes, &mapped, slot, 4) else {
            note_partial(refusal, &format!("PE export {name} address-table slot was not mapped in the examined sections, so that export was not published. The listing is partial."));
            continue;
        };
        let target = u64::from(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]));
        if target == 0 || rva_bytes(bytes, &mapped, target, 1).is_none() {
            note_partial(refusal, &format!("PE export {name} target RVA {target:#x} is not inside a mapped section, so that export was not published. The listing is partial."));
            continue;
        }
        if (export_start..export_end).contains(&target) {
            if let Some(forwarded_to) = rva_forwarder_target(bytes, &mapped, target, export_end) {
                push_symbol(symbols, refusal, LoadSymbol {
                    name_display: format!("{name} -> {forwarded_to}"),
                    value: target,
                    size: 0,
                    kind: "forwarder",
                });
            } else {
                note_partial(refusal, &format!("PE export {name} forwarder target is malformed, truncated, or outside the captured export directory, so it was not published. The listing is partial."));
            }
            continue;
        }
        let _ = base;
        push_symbol(symbols, refusal, LoadSymbol { name_display: name, value: target, size: 0, kind: "function" });
    }
    Ok(())
}

fn note_partial(refusal: &mut Option<String>, reason: &str) {
    if refusal.is_none() {
        *refusal = Some(reason.to_string());
    }
}

fn push_symbol(symbols: &mut Vec<LoadSymbol>, refusal: &mut Option<String>, symbol: LoadSymbol) {
    if symbols.len() >= 16_384 {
        if refusal.is_none() {
            *refusal = Some("Symbol listing stopped at 16384 names.".into());
        }
        return;
    }
    let retained: usize = symbols.iter().map(|old| old.name_display.len()).sum();
    if retained.saturating_add(symbol.name_display.len()) > 1024 * 1024 {
        if refusal.is_none() {
            *refusal = Some("Symbol name retention stopped at 1 MiB. Later names were not stored.".into());
        }
        return;
    }
    if symbols.iter().any(|old| old.value == symbol.value && old.name_display == symbol.name_display) {
        return;
    }
    symbols.push(symbol);
}

fn rva_bytes<'a>(bytes: &'a [u8], sections: &[(u64, u64, u64, u64)], rva: u64, len: u64) -> Option<&'a [u8]> {
    for &(start, span, raw, raw_size) in sections {
        if rva < start || rva - start >= span.min(raw_size) {
            continue;
        }
        let delta = rva - start;
        if delta >= raw_size || len > raw_size - delta {
            continue;
        }
        let at = usize::try_from(raw.checked_add(delta)?).ok()?;
        let end = at.checked_add(usize::try_from(len).ok()?)?;
        return bytes.get(at..end);
    }
    None
}

fn rva_c_string(bytes: &[u8], sections: &[(u64, u64, u64, u64)], rva: u64) -> Option<(String, bool)> {
    const CAP: usize = 256;
    let window = mapped_prefix(bytes, sections, rva, (CAP as u64) + 1)?;
    let nul = window.iter().position(|byte| *byte == 0);
    let truncated = match nul {
        Some(end) => end > CAP,
        None => true,
    };
    let end = nul.unwrap_or(window.len()).min(CAP);
    let text = String::from_utf8_lossy(&window[..end]).trim().to_string();
    if text.is_empty() || text.contains('\0') {
        return None;
    }
    Some((text, truncated))
}

fn rva_forwarder_target(bytes: &[u8], sections: &[(u64, u64, u64, u64)], rva: u64, export_end: u64) -> Option<String> {
    const CAP: usize = 256;
    let available = export_end.checked_sub(rva)?.min((CAP as u64) + 1);
    let window = mapped_prefix(bytes, sections, rva, available)?;
    let end = window.iter().position(|byte| *byte == 0)?;
    if end > CAP {
        return None;
    }
    let text = String::from_utf8_lossy(&window[..end]).trim().to_string();
    (!text.is_empty() && !text.contains('\0')).then_some(text)
}

fn mapped_prefix<'a>(bytes: &'a [u8], sections: &[(u64, u64, u64, u64)], rva: u64, len: u64) -> Option<&'a [u8]> {
    if let Some(raw) = rva_bytes(bytes, sections, rva, len) {
        return Some(raw);
    }
    let mut count = 0u64;
    while count < len {
        let next = rva.checked_add(count)?;
        if rva_bytes(bytes, sections, next, 1).is_none() {
            break;
        }
        count += 1;
    }
    if count == 0 { None } else { rva_bytes(bytes, sections, rva, count) }
}

fn slice_at(bytes: &[u8], offset: u64, size: u64) -> Option<&[u8]> {
    let start = usize::try_from(offset).ok()?;
    let len = usize::try_from(size).ok()?;
    bytes.get(start..start.checked_add(len)?)
}

fn c_name(bytes: &[u8], offset: usize) -> Option<(String, bool)> {
    const CAP: usize = 256;
    let raw = bytes.get(offset..)?;
    let nul = raw.iter().position(|byte| *byte == 0);
    let truncated = nul.is_none_or(|end| end > CAP);
    let end = nul.unwrap_or(raw.len()).min(CAP);
    let text = String::from_utf8_lossy(&raw[..end]).trim().to_string();
    (!text.is_empty()).then_some((text, truncated))
}

fn read_endian(bytes: &[u8], little: bool) -> u64 {
    let mut padded = [0u8; 8];
    if little {
        padded[..bytes.len()].copy_from_slice(bytes);
        u64::from_le_bytes(padded)
    } else {
        padded[8 - bytes.len()..].copy_from_slice(bytes);
        u64::from_be_bytes(padded)
    }
}

fn elf_word(bytes: &[u8], at: usize, width: usize, little: bool) -> std::result::Result<u64, String> {
    let raw = bytes.get(at..at.checked_add(width).ok_or("ELF field overflow")?).ok_or("ELF field is truncated")?;
    Ok(read_endian(raw, little))
}

pub(crate) fn lane_tool(name: &str) -> Option<super::LaneCall> {
    super::lane_for(name)?;
    Some(retain_lane_evidence)
}

/// The original MCP session records Evidence returned by a tool, including
/// nested inspection sources, so a later retained-evidence reference resolves.
fn retain_lane_evidence(name: &str, args: &super::Json) -> super::Result<super::Json> {
    let handler = super::lane_for(name).ok_or_else(|| format!("Unknown tool: {name}"))?;
    let value = handler(name, args)?;
    remember_tool_evidence(&value);
    Ok(value)
}

fn remember_tool_evidence(value: &super::Json) {
    let mut records = Vec::new();
    collect_returned_evidence(value, &mut records, 0);
    if records.is_empty() {
        return;
    }
    let _ = crate::session_db::with_current_session(|db| {
        db.lock().unwrap_or_else(|poison| poison.into_inner())
            .merge_evidence_bundle(records, Vec::new())
    });
}

fn collect_returned_evidence(value: &super::Json, out: &mut Vec<super::Json>, depth: usize) {
    if depth > 4 {
        return;
    }
    let Ok(id) = value.get("evidence_id").and_then(super::Json::text) else { return };
    if !id.starts_with("ev_") || value.get("evidence_format").is_err() {
        return;
    }
    if let Ok(steps) = value.get("normalized_result").and_then(|item| item.get("substeps")).and_then(super::Json::array) {
        for step in steps {
            if let Ok(evidence) = step.get("evidence") {
                collect_returned_evidence(evidence, out, depth + 1);
            }
        }
    }
    out.push(value.clone());
}
