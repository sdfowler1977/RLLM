//! Local inspection service. One JSON object per line on standard input,
//! one JSON object per line on standard output. Not an MCP server. Diagnostic
//! text stays on standard error so it cannot split a response.
use super::*;
use std::cell::Cell;

#[path = "erlang_beam.rs"]
mod erlang_beam;
#[path = "deb_package.rs"]
mod deb_package;
// The library signature matcher is reachable crate-wide so the procedure
// analysis can read the unwind frame records and the signature matches of
// the image it ranks.
#[path = "library_signatures.rs"]
pub(crate) mod library_signatures;
// The emulation engine is reachable crate-wide so the differential
// certificate in the procedure analysis can run a function through the
// same engine the emulate tools use.
#[path = "emulation.rs"]
pub(crate) mod emulation;
#[path = "apple_dmg.rs"]
mod apple_dmg;
#[path = "apple_hfs.rs"]
mod apple_hfs;
#[path = "apple_img4.rs"]
mod apple_img4;
#[path = "apple_ipsw.rs"]
mod apple_ipsw;
#[path = "apple_kernelcache.rs"]
mod apple_kernelcache;
use std::io::{Read, Seek, Write};
use std::path::Path;

struct ReadAccount {
    length: u64,
    digest: String,
    examined: u64,
    complete: bool,
    limitations: Vec<String>,
}

struct IoHooks<'a> {
    cancel: &'a dyn Fn() -> bool,
    progress: &'a mut dyn FnMut(u64, u64),
    account: &'a mut ReadAccount,
}

thread_local! {
    static IO_HOOKS: Cell<*const ()> = const { Cell::new(std::ptr::null()) };
}

fn bind_io<T>(
    cancelled: &dyn Fn() -> bool,
    progress: &mut dyn FnMut(u64, u64),
    account: &mut ReadAccount,
    body: impl FnOnce() -> T,
) -> T {
    let mut hooks = IoHooks { cancel: cancelled, progress, account };
    IO_HOOKS.with(|slot| slot.set(&hooks as *const IoHooks<'_> as *const ()));
    let value = body();
    IO_HOOKS.with(|slot| slot.set(std::ptr::null()));
    let _ = &mut hooks;
    value
}

fn io_hooks() -> Option<&'static mut IoHooks<'static>> {
    IO_HOOKS.with(|slot| {
        let hooks = slot.get();
        if hooks.is_null() {
            None
        } else {
            Some(unsafe { &mut *(hooks as *mut IoHooks<'static>) })
        }
    })
}

/// Unwinding leaves the bound hooks pointing at a frame that no longer exists,
/// so the slot is cleared before the next request binds its own hooks.
fn detach_io_hooks() {
    IO_HOOKS.with(|slot| slot.set(std::ptr::null()));
}

fn io_cancelled() -> bool {
    io_hooks().is_some_and(|hooks| (hooks.cancel)())
}

fn io_progress(done: u64, total: u64) {
    if let Some(hooks) = io_hooks() {
        (hooks.progress)(done, total);
    }
}

fn io_stop() -> Result<()> {
    if io_cancelled() { Err("Request cancelled".into()) } else { Ok(()) }
}

fn note_account(account: ReadAccount) {
    if let Some(hooks) = io_hooks() {
        *hooks.account = account;
    }
}

const MESSAGE_LIMIT: usize = 8 * 1024 * 1024;
const OVERVIEW_PREFIX: usize = 4 * 1024 * 1024;
const INLINE_MATCHES: usize = 200;

pub(crate) fn binary_stdio() {
    #[cfg(windows)]
    binary_pipes();
}

pub(super) fn serve() -> Result<()> {
    binary_stdio();
    let mut input = std::io::BufReader::new(std::io::stdin());
    let mut output = std::io::stdout();
    let mut message = Vec::new();
    loop {
        let mut chunk = [0u8; 8192];
        loop {
            let n = input.read(&mut chunk).map_err(|e| format!("Cannot read a service message: {e}"))?;
            if n == 0 {
                if message.is_empty() {
                    return Ok(());
                }
                return Err("Service input ended inside a message".into());
            }
            message.extend_from_slice(&chunk[..n]);
            if message.len() > MESSAGE_LIMIT {
                return Err("Service message exceeds 8 MiB".into());
            }
            if message.contains(&b'\n') {
                break;
            }
        }
        while let Some(split) = message.iter().position(|b| *b == b'\n') {
            let line: Vec<u8> = message.drain(..=split).collect();
            let Some(response) = respond_isolated(&line) else { continue };
            output.write_all(response.string().as_bytes()).map_err(|e| e.to_string())?;
            output.write_all(b"\n").map_err(|e| e.to_string())?;
            output.flush().map_err(|e| e.to_string())?;
        }
    }
}

#[cfg(windows)]
fn binary_pipes() {
    extern "C" {
        fn _setmode(fd: i32, mode: i32) -> i32;
    }
    unsafe {
        _setmode(0, 0x8000);
        _setmode(1, 0x8000);
    }
}

fn decode_service_line(line: &[u8]) -> Result<&str> {
    let line = line.strip_suffix(b"\n").unwrap_or(line);
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    std::str::from_utf8(line).map_err(|_| "service message is not UTF-8".to_string())
}

fn response_for_line(line: &[u8]) -> Option<Json> {
    let text = match decode_service_line(line) {
        Ok(text) => text,
        Err(error) => return Some(reply_error(&format!("Parse error: {error}"))),
    };
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    Some(match parse(trimmed) {
        Ok(value) => respond(&value),
        Err(error) => reply_error(&format!("Parse error: {error}")),
    })
}

/// One request costs one response. A handler that panics is caught here and
/// answered with the product's structured error vocabulary, so the remaining
/// queued requests are still served; the panic text stays on standard error.
fn respond_isolated(line: &[u8]) -> Option<Json> {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| response_for_line(line))) {
        Ok(response) => response,
        Err(payload) => {
            detach_io_hooks();
            let error = crate::mcp_server::panic_tool_error(&requested_tool(line), &*payload);
            Some(reply_error(&error.string()))
        }
    }
}

/// The tool the failed request named, when its text could be read at all.
fn requested_tool(line: &[u8]) -> String {
    let Ok(text) = decode_service_line(line) else { return String::new() };
    let Ok(message) = parse(text.trim()) else { return String::new() };
    message.get("tool").ok().and_then(|value| value.text().ok()).unwrap_or("").to_owned()
}

fn reply_ok(text: &str) -> Json {
    obj(vec![("ok", Bool(true)), ("text", s(text))])
}

fn reply_error(message: &str) -> Json {
    obj(vec![("ok", Bool(false)), ("error", s(message))])
}

fn respond(message: &Json) -> Json {
    let tool = text(message, "tool");
    if tool.is_empty() {
        return reply_error("Name a tool");
    }
    if tool == "list" {
        return obj(vec![("ok", Bool(true)), ("tools", Arr(tool_names()))]);
    }
    match call_tool(&tool, message) {
        Ok(text) => reply_ok(&text),
        Err(error) => reply_error(&error),
    }
}

fn tool_names() -> Vec<Json> {
    [
        "file_report",
        "instruction_report",
        "container_report",
        "packet_report",
        "byte_matches",
        "text_runs",
        "byte_window",
        "entropy_report",
        "host_devices",
        "address_map",
        "mach_report",
        "certificate_report",
        "delay_import_report",
        "device_tree_report",
        "signing_block",
        "hardening_report",
        "class_report",
        "firmware_report",
        "property_report",
        "archive_report",
        "build_info",
        "model_report",
        "database_report",
        "note_report",
        "wasm_report",
        "dex_report",
        "script_report",
        "managed_report",
        "shortcut_report",
        "import_report",
        "export_report",
        "file_compare",
        "python_header",
        "debug_link",
        "dependency_report",
        "resource_report",
        "load_config_report",
        "beam_report",
        "dwarf_report",
        "image_report",
        "symbol_report",
        "pdb_report",
        "line_report",
        "mach_symbol_report",
        "relocation_report",
        "exception_report",
        "unwind_report",
        "init_array_report",
        "function_start_report",
        "data_in_code_report",
        "dyld_info_report",
        "tls_report",
        "dynamic_symbol_report",
        "encryption_report",
        "source_version_report",
        "code_signature_report",
        "linker_option_report",
        "version_min_report",
        "indirect_symbol_report",
        "bound_import_report",
        "twolevel_hint_report",
        "routine_report",
        "comment_report",
        "interpreter_report",
        "rich_report",
        "frame_header_report",
        "coff_symbol_report",
        "dylib_report",
        "clr_report",
        "checksum_report",
        "elf_abi_report",
        "subsystem_report",
        "elf_machine_report",
        "rela_report",
        "gnu_stack_report",
        "coff_time_report",
        "flags_report",
        "build_id_report",
        "image_base_report",
        "file_flags_report",
        "section_count_report",
        "slice_report",
        "export_base_report",
        "dll_flags_report",
        "header_flags_report",
        "program_count_report",
        "pe_section_count_report",
        "optional_magic_report",
        "elf_class_report",
        "image_size_report",
        "file_type_report",
        "linker_report",
        "elf_flags_report",
        "cpu_report",
        "alignment_report",
        "header_size_report",
        "version_report",
        "command_count_report",
        "stack_report",
        "heap_report",
        "entry_report",
        "elf_size_report",
        "directory_count_report",
        "os_report",
        "image_version_report",
        "subsystem_version_report",
        "subtype_report",
        "code_base_report",
        "code_size_report",
        "loader_report",
        "reserved_report",
        "initialized_report",
        "uninitialized_report",
        "elf_offset_report",
        "win32_report",
        "coff_machine_report",
        "base_data_report",
        "dos_report",
        "magic_report",
        "section_name_report",
        "program_report",
        "section_flag_report",
        "export_dir_report",
        "section_span_report",
        "elf_section_report",
        "import_dir_report",
        "reloc_dir_report",
        "resource_dir_report",
        "exception_dir_report",
        "security_dir_report",
        "elf_section_span_report",
        "iat_dir_report",
        "delay_dir_report",
        "tls_dir_report",
        "elf_program_span_report",
        "arch_dir_report",
        "gp_dir_report",
        "config_dir_report",
        "bound_dir_report",
        "program_flag_report",
        "elf_section_flag_report",
        "raw_ptr_report",
        "line_number_report",
        "reloc_ptr_report",
        "program_align_report",
        "section_align_report",
        "section_link_report",
        "section_offset_report",
        "entry_size_report",
        "program_mem_report",
        "segment_report",
        "segment_prot_report",
        "mach_section_count_report",
        "phys_addr_report",
        "section_name_index_report",
        "mach_section_report",
        "uuid_report",
        "rpath_report",
        "reloc_block_report",
        "main_report",
        "dylinker_report",
        "build_version_report",
        "coff_reloc_report",
        "mach_section_align_report",
        "mach_section_reloc_report",
        "fixup_report",
        "export_trie_report",
        "reloc_entry_report",
        "mach_reloc_report",
        "dynsym_report",
        "export_name_report",
        "elf_rel_report",
        "mach_indirect_report",
        "thread_report",
        "import_meta_report",
        "export_slot_report",
        "sym_name_report",
        "symtab_report",
        "resource_entry_report",
        "resource_data_report",
        "line_entry_report",
        "elf_note_report",
        "nlist_report",
        "dyn_name_report",
        "mach_sym_name_report",
        "import_lookup_report",
        "bound_stamp_report",
        "export_func_report",
        "tls_callback_report",
        "resource_string_report",
        "mach_section_kind_report",
        "name_ordinal_report",
        "unwind_record_report",
        "needed_report",
        "sub_path_report",
        "soname_report",
        "runpath_report",
        "cert_header_report",
        "delay_stamp_report",
        "init_address_report",
        "fini_address_report",
        "tls_index_report",
        "env_report",
        "symbol_version_report",
        "journal_record",
        "trace_listing",
        "code_cache",
        "rust_audit",
        "apple_crash",
        "package_metadata",
        "swift_symbol",
        "api_contract",
        "core_image",
        "nupkg_listing",
        "fuse_bytes",
        "module_info",
        "il2cpp_header",
        "volume_header",
        "debug_name",
        "asset_header",
        "nvram_entry",
        "keyed_marker",
        "wasm_section",
        "msf_header",
        "archive_member",
        "rsds_path",
        "export_name",
        "section_text",
        "import_library",
        "reloc_block",
        "rich_mark",
        "cab_header",
        "font_sfnt",
        "gzip_header",
        "tar_member",
        "zstd_frame",
        "ole_header",
        "bzip2_header",
        "xz_header",
        "wav_header",
        "bmp_header",
        "ogg_page",
        "gif_header",
        "jpeg_marker",
        "flac_header",
        "seven_zip",
        "id3_header",
        "png_ihdr",
        "midi_header",
        "webp_header",
        "psd_header",
        "tiff_header",
        "avi_header",
        "cpio_header",
        "crx_header",
        "icc_header",
        "woff_header",
        "rpm_header",
        "woff2_header",
        "squash_magic",
        "xar_header",
        "arj_header",
        "lzh_header",
        "iso_header",
        "sit_header",
        "zoo_header",
        "hqx_header",
        "pack_header",
        "ext_magic",
        "qcow_header",
        "vhd_header",
        "vhdx_header",
        "udf_header",
        "ntfs_boot",
        "btrfs_magic",
        "xfs_magic",
        "apfs_magic",
        "f2fs_magic",
        "hfs_magic",
        "luks_header",
        "reiser_magic",
        "lvm_label",
        "fat32_type",
        "swap_magic",
        "jfs_magic",
        "exfat_type",
        "gpt_header",
        "mbr_signature",
        "ocfs_magic",
        "nilfs_magic",
        "minix_magic",
        "romfs_magic",
        "cram_magic",
        "befs_magic",
        "erofs_magic",
        "hpfs_magic",
        "xiafs_magic",
        "vxfs_magic",
        "affs_magic",
        "sysv_magic",
        "ubifs_magic",
        "jffs2_magic",
        "zonefs_magic",
        "logfs_magic",
        "omfs_magic",
        "bfs_magic",
        "gfs2_magic",
        "qnx6_magic",
        "efs_magic",
        "apm_header",
        "hs_header",
        "fat16_type",
        "sun_label",
        "ufs_magic",
        "bsd_label",
        "lz4_frame",
        "ar_magic",
        "rar_header",
        "compress_magic",
        "lha_header",
        "ace_header",
        "sqlite_header",
        "lzip_header",
        "pcap_header",
        "pcapng_header",
        "lzop_header",
        "snappy_header",
        "webm_header",
        "pdf_header",
        "flv_header",
        "swf_header",
        "asf_header",
        "mp4_header",
    ]
    .into_iter()
    .map(s)
    .collect()
}

fn call_tool(name: &str, args: &Json) -> Result<String> {
    match name {
        "file_report" => file_overview(args),
        "instruction_report" => instruction_listing(args),
        "container_report" => container_marks(args),
        "packet_report" => packet_report(args),
        "byte_matches" => byte_search(args),
        "text_runs" => text_strings(args),
        "byte_window" => byte_range(args),
        "entropy_report" => entropy_report(args),
        "host_devices" => Ok(super::device::connected_text()),
        "address_map" => address_map(args),
        "mach_report" => mach_report(args),
        "certificate_report" => certificate_report(args),
        "delay_import_report" => delay_import_report(args),
        "device_tree_report" => device_tree_report(args),
        "signing_block" => signing_block_report(args),
        "hardening_report" => hardening_report(args),
        "class_report" => class_report(args),
        "firmware_report" => firmware_report(args),
        "property_report" => property_report(args),
        "archive_report" => archive_report(args),
        "build_info" => build_info(args),
        "model_report" => model_report(args),
        "database_report" => database_report(args),
        "note_report" => note_report(args),
        "wasm_report" => wasm_report(args),
        "dex_report" => dex_report(args),
        "script_report" => script_report(args),
        "managed_report" => managed_report(args),
        "shortcut_report" => shortcut_report(args),
        "import_report" => import_report(args),
        "export_report" => export_report(args),
        "file_compare" => file_compare(args),
        "python_header" => python_header(args),
        "debug_link" => debug_link_report(args),
        "dependency_report" => dependency_report(args),
        "resource_report" => resource_report(args),
        "load_config_report" => load_config_report(args),
        "beam_report" => beam_report(args),
        "dwarf_report" => dwarf_report(args),
        "image_report" => image_report(args),
        "symbol_report" => symbol_report(args),
        "pdb_report" => pdb_report(args),
        "line_report" => line_report(args),
        "mach_symbol_report" => mach_symbol_report(args),
        "relocation_report" => relocation_report(args),
        "exception_report" => exception_report(args),
        "unwind_report" => unwind_report(args),
        "init_array_report" => init_array_report(args),
        "function_start_report" => function_start_report(args),
        "data_in_code_report" => data_in_code_report(args),
        "dyld_info_report" => dyld_info_report(args),
        "tls_report" => tls_report(args),
        "dynamic_symbol_report" => dynamic_symbol_report(args),
        "encryption_report" => encryption_report(args),
        "source_version_report" => source_version_report(args),
        "code_signature_report" => code_signature_report(args),
        "linker_option_report" => linker_option_report(args),
        "version_min_report" => version_min_report(args),
        "indirect_symbol_report" => indirect_symbol_report(args),
        "bound_import_report" => bound_import_report(args),
        "twolevel_hint_report" => twolevel_hint_report(args),
        "routine_report" => routine_report(args),
        "comment_report" => comment_report(args),
        "interpreter_report" => interpreter_report(args),
        "rich_report" => rich_report(args),
        "frame_header_report" => frame_header_report(args),
        "coff_symbol_report" => coff_symbol_report(args),
        "dylib_report" => dylib_report(args),
        "clr_report" => clr_report(args),
        "checksum_report" => checksum_report(args),
        "elf_abi_report" => elf_abi_report(args),
        "subsystem_report" => subsystem_report(args),
        "elf_machine_report" => elf_machine_report(args),
        "rela_report" => rela_report(args),
        "gnu_stack_report" => gnu_stack_report(args),
        "coff_time_report" => coff_time_report(args),
        "flags_report" => flags_report(args),
        "build_id_report" => build_id_report(args),
        "image_base_report" => image_base_report(args),
        "file_flags_report" => file_flags_report(args),
        "section_count_report" => section_count_report(args),
        "slice_report" => slice_report(args),
        "export_base_report" => export_base_report(args),
        "dll_flags_report" => dll_flags_report(args),
        "header_flags_report" => header_flags_report(args),
        "program_count_report" => program_count_report(args),
        "pe_section_count_report" => pe_section_count_report(args),
        "optional_magic_report" => optional_magic_report(args),
        "elf_class_report" => elf_class_report(args),
        "image_size_report" => image_size_report(args),
        "file_type_report" => file_type_report(args),
        "linker_report" => linker_report(args),
        "elf_flags_report" => elf_flags_report(args),
        "cpu_report" => cpu_report(args),
        "alignment_report" => alignment_report(args),
        "header_size_report" => header_size_report(args),
        "version_report" => version_report(args),
        "command_count_report" => command_count_report(args),
        "stack_report" => stack_report(args),
        "heap_report" => heap_report(args),
        "entry_report" => entry_report(args),
        "elf_size_report" => elf_size_report(args),
        "directory_count_report" => directory_count_report(args),
        "os_report" => os_report(args),
        "image_version_report" => image_version_report(args),
        "subsystem_version_report" => subsystem_version_report(args),
        "subtype_report" => subtype_report(args),
        "code_base_report" => code_base_report(args),
        "code_size_report" => code_size_report(args),
        "loader_report" => loader_report(args),
        "reserved_report" => reserved_report(args),
        "initialized_report" => initialized_report(args),
        "uninitialized_report" => uninitialized_report(args),
        "elf_offset_report" => elf_offset_report(args),
        "win32_report" => win32_report(args),
        "coff_machine_report" => coff_machine_report(args),
        "base_data_report" => base_data_report(args),
        "dos_report" => dos_report(args),
        "magic_report" => magic_report(args),
        "section_name_report" => section_name_report(args),
        "program_report" => program_report(args),
        "section_flag_report" => section_flag_report(args),
        "export_dir_report" => export_dir_report(args),
        "section_span_report" => section_span_report(args),
        "elf_section_report" => elf_section_report(args),
        "import_dir_report" => import_dir_report(args),
        "reloc_dir_report" => reloc_dir_report(args),
        "resource_dir_report" => resource_dir_report(args),
        "exception_dir_report" => exception_dir_report(args),
        "security_dir_report" => security_dir_report(args),
        "elf_section_span_report" => elf_section_span_report(args),
        "iat_dir_report" => iat_dir_report(args),
        "delay_dir_report" => delay_dir_report(args),
        "tls_dir_report" => tls_dir_report(args),
        "elf_program_span_report" => elf_program_span_report(args),
        "arch_dir_report" => arch_dir_report(args),
        "gp_dir_report" => gp_dir_report(args),
        "config_dir_report" => config_dir_report(args),
        "bound_dir_report" => bound_dir_report(args),
        "program_flag_report" => program_flag_report(args),
        "elf_section_flag_report" => elf_section_flag_report(args),
        "raw_ptr_report" => raw_ptr_report(args),
        "line_number_report" => line_number_report(args),
        "reloc_ptr_report" => reloc_ptr_report(args),
        "program_align_report" => program_align_report(args),
        "section_align_report" => section_align_report(args),
        "section_link_report" => section_link_report(args),
        "section_offset_report" => section_offset_report(args),
        "entry_size_report" => entry_size_report(args),
        "program_mem_report" => program_mem_report(args),
        "segment_report" => segment_report(args),
        "segment_prot_report" => segment_prot_report(args),
        "mach_section_count_report" => mach_section_count_report(args),
        "phys_addr_report" => phys_addr_report(args),
        "section_name_index_report" => section_name_index_report(args),
        "mach_section_report" => mach_section_report(args),
        "uuid_report" => uuid_report(args),
        "rpath_report" => rpath_report(args),
        "reloc_block_report" => reloc_block_report(args),
        "main_report" => main_report(args),
        "dylinker_report" => dylinker_report(args),
        "build_version_report" => build_version_report(args),
        "coff_reloc_report" => coff_reloc_report(args),
        "mach_section_align_report" => mach_section_align_report(args),
        "mach_section_reloc_report" => mach_section_reloc_report(args),
        "fixup_report" => fixup_report(args),
        "export_trie_report" => export_trie_report(args),
        "reloc_entry_report" => reloc_entry_report(args),
        "mach_reloc_report" => mach_reloc_report(args),
        "dynsym_report" => dynsym_report(args),
        "export_name_report" => export_name_report(args),
        "elf_rel_report" => elf_rel_report(args),
        "mach_indirect_report" => mach_indirect_report(args),
        "thread_report" => thread_report(args),
        "import_meta_report" => import_meta_report(args),
        "export_slot_report" => export_slot_report(args),
        "sym_name_report" => sym_name_report(args),
        "symtab_report" => symtab_report(args),
        "resource_entry_report" => resource_entry_report(args),
        "resource_data_report" => resource_data_report(args),
        "line_entry_report" => line_entry_report(args),
        "elf_note_report" => elf_note_report(args),
        "nlist_report" => nlist_report(args),
        "dyn_name_report" => dyn_name_report(args),
        "mach_sym_name_report" => mach_sym_name_report(args),
        "import_lookup_report" => import_lookup_report(args),
        "bound_stamp_report" => bound_stamp_report(args),
        "export_func_report" => export_func_report(args),
        "tls_callback_report" => tls_callback_report(args),
        "resource_string_report" => resource_string_report(args),
        "mach_section_kind_report" => mach_section_kind_report(args),
        "name_ordinal_report" => name_ordinal_report(args),
        "unwind_record_report" => unwind_record_report(args),
        "needed_report" => needed_report(args),
        "sub_path_report" => sub_path_report(args),
        "soname_report" => soname_report(args),
        "runpath_report" => runpath_report(args),
        "cert_header_report" => cert_header_report(args),
        "delay_stamp_report" => delay_stamp_report(args),
        "init_address_report" => init_address_report(args),
        "fini_address_report" => fini_address_report(args),
        "tls_index_report" => tls_index_report(args),
        "env_report" => env_report(args),
        "symbol_version_report" => symbol_version_report(args),
        "journal_record" => journal_record(args),
        "trace_listing" => trace_listing(args),
        "code_cache" => code_cache(args),
        "rust_audit" => rust_audit(args),
        "apple_crash" => apple_crash(args),
        "package_metadata" => package_metadata(args),
        "swift_symbol" => swift_symbol(args),
        "api_contract" => api_contract(args),
        "core_image" => core_image(args),
        "nupkg_listing" => nupkg_listing(args),
        "fuse_bytes" => fuse_bytes(args),
        "module_info" => module_info(args),
        "il2cpp_header" => il2cpp_header(args),
        "volume_header" => volume_header(args),
        "debug_name" => debug_name(args),
        "asset_header" => asset_header(args),
        "nvram_entry" => nvram_entry(args),
        "keyed_marker" => keyed_marker(args),
        "wasm_section" => wasm_section(args),
        "msf_header" => msf_header(args),
        "archive_member" => archive_member(args),
        "rsds_path" => rsds_path(args),
        "export_name" => export_name(args),
        "section_text" => section_text(args),
        "import_library" => import_library(args),
        "reloc_block" => reloc_block(args),
        "rich_mark" => rich_mark(args),
        "cab_header" => cab_header(args),
        "font_sfnt" => font_sfnt(args),
        "gzip_header" => gzip_header(args),
        "tar_member" => tar_member(args),
        "zstd_frame" => zstd_frame(args),
        "ole_header" => ole_header(args),
        "bzip2_header" => bzip2_header(args),
        "xz_header" => xz_header(args),
        "wav_header" => wav_header(args),
        "bmp_header" => bmp_header(args),
        "ogg_page" => ogg_page(args),
        "gif_header" => gif_header(args),
        "jpeg_marker" => jpeg_marker(args),
        "flac_header" => flac_header(args),
        "seven_zip" => seven_zip(args),
        "id3_header" => id3_header(args),
        "png_ihdr" => png_ihdr(args),
        "midi_header" => midi_header(args),
        "webp_header" => webp_header(args),
        "psd_header" => psd_header(args),
        "tiff_header" => tiff_header(args),
        "avi_header" => avi_header(args),
        "cpio_header" => cpio_header(args),
        "crx_header" => crx_header(args),
        "icc_header" => icc_header(args),
        "woff_header" => woff_header(args),
        "rpm_header" => rpm_header(args),
        "woff2_header" => woff2_header(args),
        "squash_magic" => squash_magic(args),
        "xar_header" => xar_header(args),
        "arj_header" => arj_header(args),
        "lzh_header" => lzh_header(args),
        "iso_header" => iso_header(args),
        "sit_header" => sit_header(args),
        "zoo_header" => zoo_header(args),
        "hqx_header" => hqx_header(args),
        "pack_header" => pack_header(args),
        "ext_magic" => ext_magic(args),
        "qcow_header" => qcow_header(args),
        "vhd_header" => vhd_header(args),
        "vhdx_header" => vhdx_header(args),
        "udf_header" => udf_header(args),
        "ntfs_boot" => ntfs_boot(args),
        "btrfs_magic" => btrfs_magic(args),
        "xfs_magic" => xfs_magic(args),
        "apfs_magic" => apfs_magic(args),
        "f2fs_magic" => f2fs_magic(args),
        "hfs_magic" => hfs_magic(args),
        "luks_header" => luks_header(args),
        "reiser_magic" => reiser_magic(args),
        "lvm_label" => lvm_label(args),
        "fat32_type" => fat32_type(args),
        "swap_magic" => swap_magic(args),
        "jfs_magic" => jfs_magic(args),
        "exfat_type" => exfat_type(args),
        "gpt_header" => gpt_header(args),
        "mbr_signature" => mbr_signature(args),
        "ocfs_magic" => ocfs_magic(args),
        "nilfs_magic" => nilfs_magic(args),
        "minix_magic" => minix_magic(args),
        "romfs_magic" => romfs_magic(args),
        "cram_magic" => cram_magic(args),
        "befs_magic" => befs_magic(args),
        "erofs_magic" => erofs_magic(args),
        "hpfs_magic" => hpfs_magic(args),
        "xiafs_magic" => xiafs_magic(args),
        "vxfs_magic" => vxfs_magic(args),
        "affs_magic" => affs_magic(args),
        "sysv_magic" => sysv_magic(args),
        "ubifs_magic" => ubifs_magic(args),
        "jffs2_magic" => jffs2_magic(args),
        "zonefs_magic" => zonefs_magic(args),
        "logfs_magic" => logfs_magic(args),
        "omfs_magic" => omfs_magic(args),
        "bfs_magic" => bfs_magic(args),
        "gfs2_magic" => gfs2_magic(args),
        "qnx6_magic" => qnx6_magic(args),
        "efs_magic" => efs_magic(args),
        "apm_header" => apm_header(args),
        "hs_header" => hs_header(args),
        "fat16_type" => fat16_type(args),
        "sun_label" => sun_label(args),
        "ufs_magic" => ufs_magic(args),
        "bsd_label" => bsd_label(args),
        "lz4_frame" => lz4_frame(args),
        "ar_magic" => ar_magic(args),
        "rar_header" => rar_header(args),
        "compress_magic" => compress_magic(args),
        "lha_header" => lha_header(args),
        "ace_header" => ace_header(args),
        "sqlite_header" => sqlite_header(args),
        "lzip_header" => lzip_header(args),
        "pcap_header" => pcap_header(args),
        "pcapng_header" => pcapng_header(args),
        "lzop_header" => lzop_header(args),
        "snappy_header" => snappy_header(args),
        "webm_header" => webm_header(args),
        "pdf_header" => pdf_header(args),
        "flv_header" => flv_header(args),
        "swf_header" => swf_header(args),
        "asf_header" => asf_header(args),
        "mp4_header" => mp4_header(args),
        "match_library_signatures" => library_signatures::report(args),
        "wss_exchange" => wss::report(args),
        "wake_on_lan" => wol::report(args),
        "inspect_uniffi_library" => inspect_uniffi_library::report(args),
        other => Err(format!("Tool {other} is not implemented")),
    }
}

fn path_arg(args: &Json) -> Result<std::path::PathBuf> {
    let text = text(args, "path");
    if text.is_empty() || text.contains('\0') {
        return Err("Name a file path".into());
    }
    Ok(std::path::PathBuf::from(text))
}

fn output_arg(args: &Json, required: bool) -> Result<Option<std::path::PathBuf>> {
    let text = text(args, "output");
    if text.is_empty() {
        if required {
            return Err("Name a new output file".into());
        }
        return Ok(None);
    }
    if text.contains('\0') {
        return Err("Output path is invalid".into());
    }
    let path = std::path::PathBuf::from(text);
    if path.exists() {
        return Err("Output already exists and was not replaced".into());
    }
    Ok(Some(path))
}

fn open_file(path: &Path) -> Result<(std::fs::File, u64)> {
    let meta = std::fs::metadata(path).map_err(|e| format!("Cannot open the named file: {e}"))?;
    if !meta.is_file() {
        return Err("The named path is not a regular file".into());
    }
    let file = std::fs::File::open(path).map_err(|e| format!("Cannot open the named file: {e}"))?;
    Ok((file, meta.len()))
}

fn read_prefix(path: &Path) -> Result<(u64, String, Vec<u8>)> {
    read_limited(path, OVERVIEW_PREFIX as u64, None)
}

fn read_limited(path: &Path, examine_limit: u64, window: Option<(u64, u64)>) -> Result<(u64, String, Vec<u8>)> {
    read_captured(path, examine_limit, window, true, None)
}

fn read_captured(
    path: &Path, examine_limit: u64, window: Option<(u64, u64)>, record: bool,
    deadline: Option<std::time::Instant>,
) -> Result<(u64, String, Vec<u8>)> {
    let (mut file, len) = open_file(path)?;
    let mut hasher = incremental_digest::Digest::new();
    let mut prefix = Vec::new();
    let mut buffer = [0u8; 65536];
    let mut total = 0u64;
    let mut reported = 0u64;
    let stride = (len / 128).max(1024 * 1024);
    let keep_until = window.map(|(offset, length)| offset.saturating_add(length)).unwrap_or(examine_limit).min(examine_limit);
    loop {
        io_stop()?;
        if deadline.is_some_and(|limit| std::time::Instant::now() > limit) {
            return Err("worker_timeout_ms elapsed before the file read finished".into());
        }
        let n = file.read(&mut buffer).map_err(|e| format!("Cannot read the named file: {e}"))?;
        if n == 0 {
            break;
        }
        hasher.update(&buffer[..n]).map_err(|e| e.to_string())?;
        if (total as usize) < keep_until as usize && prefix.len() < keep_until as usize {
            let room = (keep_until as usize).saturating_sub(prefix.len());
            prefix.extend_from_slice(&buffer[..n.min(room)]);
        }
        total += n as u64;
        if stride > 0 && total / stride > reported {
            reported = total / stride;
            io_progress(total, len);
        }
    }
    if total != len {
        return Err("The file length changed while it was read".into());
    }
    let digest = hasher.finish();
    let examined = (keep_until as usize).min(prefix.len()) as u64;
    let complete = examined == len && window.is_none();
    let mut limitations = Vec::new();
    if examined < len {
        limitations.push(format!("Examined {examined} of {len} bytes. The digest covers the whole file."));
    }
    if record {
        note_account(ReadAccount { length: len, digest: digest.clone(), examined, complete, limitations });
    }
    if let Some((offset, _)) = window {
        if offset > prefix.len() as u64 {
            prefix.clear();
        } else {
            prefix.drain(..offset as usize);
        }
    }
    Ok((len, digest, prefix))
}

fn entropy_report(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let block = match args.get("block_size") {
        Err(_) => 4096u64,
        Ok(Num(value)) => value.parse::<u64>().map_err(|_| "block_size must be an integer".to_string())?,
        Ok(_) => return Err("block_size must be an integer".into()),
    };
    if !(256..=65536).contains(&block) || !block.is_power_of_two() {
        return Err("block_size must be a power of two from 256 to 65536".into());
    }
    let offset = optional_u64(args, "offset")?.unwrap_or(0);
    let length = optional_u64(args, "length")?;
    let detail = match optional_text(args, "detail")?.unwrap_or("summary") {
        "summary" => "summary",
        "complete" => "complete",
        other => return Err(format!("detail must be summary or complete, not {other}")),
    };
    let (mut file, len) = open_file(&path)?;
    if offset > len {
        return Err("offset is past the end of the file".into());
    }
    let window = length.unwrap_or(len - offset).min(len - offset);
    let mut hasher = incremental_digest::Digest::new();
    let mut skip = offset;
    let mut hashed = 0u64;
    let mut scratch = [0u8; 65536];
    while skip > 0 {
        io_stop()?;
        let room = (skip as usize).min(scratch.len());
        let n = file.read(&mut scratch[..room]).map_err(|error| error.to_string())?;
        if n == 0 {
            return Err("The file ended before the measured window".into());
        }
        hasher.update(&scratch[..n]).map_err(|error| error.to_string())?;
        skip -= n as u64;
        hashed += n as u64;
    }
    let mut remaining = window;
    let mut counts = [0u64; 256];
    let mut blocks = Vec::new();
    let mut high = Vec::new();
    let mut low = Vec::new();
    let mut at = offset;
    while remaining > 0 {
        io_stop()?;
        if blocks.len() >= 32_768 {
            note_limit("Entropy stopped at 32768 blocks.");
            break;
        }
        let room = (remaining as usize).min(block as usize);
        let mut buffer = vec![0u8; room];
        let got = file.read(&mut buffer).map_err(|error| error.to_string())?;
        if got < buffer.len() {
            return Err("The measured window ended before the recorded file length".into());
        }
        hasher.update(&buffer).map_err(|error| error.to_string())?;
        hashed += buffer.len() as u64;
        let mut local = [0u64; 256];
        for byte in &buffer {
            local[*byte as usize] += 1;
            counts[*byte as usize] += 1;
        }
        let value = shannon(&local, buffer.len() as u64);
        blocks.push((at, buffer.len() as u64, value));
        record_run(&mut high, &mut low, at, buffer.len() as u64, value);
        at += buffer.len() as u64;
        remaining -= buffer.len() as u64;
        io_progress(at - offset, window);
    }
    while hashed < len {
        io_stop()?;
        let n = file.read(&mut scratch).map_err(|error| error.to_string())?;
        if n == 0 {
            break;
        }
        hasher.update(&scratch[..n]).map_err(|error| error.to_string())?;
        hashed += n as u64;
    }
    if hashed != len {
        return Err("The file length changed while it was measured".into());
    }
    let digest = hasher.finish();
    note_account(ReadAccount {
        length: len,
        digest: digest.clone(),
        examined: window - remaining,
        complete: hashed == len && offset == 0 && remaining == 0,
        limitations: Vec::new(),
    });
    let selected = window - remaining;
    let mut file_entropy = shannon(&counts, selected);
    if offset == 0 && selected == len && block == 65536 {
        if let Ok(measured) = super::field_records::entropy_file(&path) {
            if let Some(figure) = measured.split("byte entropy ").nth(1).and_then(|line| line.lines().next()) {
                if figure == format!("{file_entropy:.4}") {
                    if let Ok(parsed) = figure.parse::<f64>() {
                        file_entropy = parsed;
                    }
                }
            }
        }
    }
    let mut report = format!(
        "file {}\nlength {len}\nSHA-256 {digest}\nwindow offset {offset} length {selected}\nblock_size {block}\nbyte entropy {:.4}\nblocks {}\n",
        path.display(),
        file_entropy,
        blocks.len()
    );
    report.push_str(&format_runs("high", &high));
    report.push_str(&format_runs("low", &low));
    if detail == "complete" {
        for (start, size, value) in &blocks {
            report.push_str(&format!("block {start:#x} length {size} entropy {value:.4}\n"));
        }
    } else {
        report.push_str("detail summary returns file entropy and the longest high and low runs. Pass detail complete for one row per block.\n");
    }
    if remaining > 0 {
        report.push_str("The selected window was longer than 32768 blocks. Later blocks were not measured.\n");
    }
    Ok(report)
}

fn optional_u64(args: &Json, key: &str) -> Result<Option<u64>> {
    match args.get(key) {
        Err(_) | Ok(Null) => Ok(None),
        Ok(Num(value)) => value.parse::<u64>().map(Some).map_err(|_| format!("{key} must be an integer")),
        Ok(_) => Err(format!("{key} must be an integer")),
    }
}

fn optional_text<'a>(args: &'a Json, key: &str) -> Result<Option<&'a str>> {
    match args.get(key) {
        Err(_) | Ok(Null) => Ok(None),
        Ok(Str(value)) => Ok(Some(value)),
        Ok(_) => Err(format!("{key} must be text")),
    }
}

fn bounded_u64(args: &Json, key: &str, default: u64, min: u64, max: u64) -> Result<u64> {
    match optional_u64(args, key)? {
        None => Ok(default),
        Some(value) if (min..=max).contains(&value) => Ok(value),
        Some(value) => Err(format!("{key} {value} is outside {min}..={max}")),
    }
}

fn mark_coverage_partial(reason: &str) {
    if let Some(hooks) = io_hooks() {
        hooks.account.complete = false;
        if !hooks.account.limitations.iter().any(|item| item == reason) {
            hooks.account.limitations.push(reason.to_string());
        }
    }
}

fn shannon(counts: &[u64; 256], total: u64) -> f64 {
    if total == 0 {
        return 0.0;
    }
    let mut entropy = 0.0;
    for count in counts {
        if *count == 0 {
            continue;
        }
        let p = *count as f64 / total as f64;
        entropy -= p * p.log2();
    }
    entropy
}

fn record_run(high: &mut Vec<(u64, u64, f64)>, low: &mut Vec<(u64, u64, f64)>, at: u64, len: u64, value: f64) {
    let target = if value >= 7.2 { Some(high) } else if value <= 1.0 { Some(low) } else { None };
    let Some(runs) = target else { return };
    if let Some(last) = runs.last_mut() {
        if last.0 + last.1 == at && (last.2 - value).abs() < 0.0001 {
            last.1 += len;
            return;
        }
    }
    runs.push((at, len, value));
}

fn format_runs(label: &str, runs: &[(u64, u64, f64)]) -> String {
    let mut ordered = runs.to_vec();
    ordered.sort_by(|left, right| right.1.cmp(&left.1).then(left.0.cmp(&right.0)));
    let mut text = String::new();
    for (offset, len, value) in ordered.into_iter().take(10) {
        text.push_str(&format!("{label} run {offset:#x} length {len} entropy {value:.4}\n"));
    }
    text
}

fn note_limit(text: &str) {
    if let Some(hooks) = io_hooks() {
        hooks.account.limitations.push(text.into());
    }
}

fn classes_text(path: &Path) -> Result<String> {
    match super::declared_records::classes_body(path)? {
        super::declared_records::MemberBody::Missing => Ok(String::new()),
        super::declared_records::MemberBody::Unread(text) => Ok(text),
        super::declared_records::MemberBody::Body { method, expected, bytes } => {
            let plain = if method == 0 {
                if bytes.len() as u64 != expected {
                    return Ok("classes.dex stored size does not match its declared size, so it was not read as a DEX file.\n".into());
                }
                bytes
            } else {
                match super::compression::inflate(&bytes, expected as usize) {
                    Ok(plain) => plain,
                    Err(error) => return Ok(format!("classes.dex was not expanded: {error}\n")),
                }
            };
            let len = plain.len() as u64;
            Ok(super::dex::analyze_with_cancel(&plain, true, len, &|| false).unwrap_or_else(|| "classes.dex was copied from the archive and does not start with a DEX header.\n".into()))
        }
    }
}

fn direct_edge_text(bytes: &[u8], regions: &[super::control_flow::Region], bits64: bool) -> String {
    let spans: Vec<super::x86_words::Span> = regions.iter().map(|region| super::x86_words::Span {
        offset: region.offset,
        address: region.address,
        size: region.file_size,
        executable: region.executable,
    }).collect();
    super::x86_words::direct_edges(bytes, &spans, bits64, 64)
}

fn pe_width(bytes: &[u8]) -> Option<bool> {
    if bytes.len() < 0x40 || &bytes[..2] != b"MZ" { return None; }
    let pe = u32::from_le_bytes(bytes[0x3c..0x40].try_into().ok()?) as usize;
    let header = bytes.get(pe..pe + 6)?;
    if &header[..4] != b"PE\0\0" { return None; }
    match u16::from_le_bytes([header[4], header[5]]) {
        0x14c => Some(false),
        0x8664 => Some(true),
        _ => None,
    }
}

fn elf_width(bytes: &[u8]) -> Option<bool> {
    if bytes.len() < 20 || &bytes[..4] != b"\x7fELF" || bytes[5] != 1 { return None; }
    match (bytes[4], u16::from_le_bytes([bytes[18], bytes[19]])) {
        (1, 3) => Some(false),
        (2, 62) => Some(true),
        _ => None,
    }
}

fn file_overview(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (len, digest, prefix) = read_prefix(&path)?;
    let complete = prefix.len() as u64 == len;
    let mut report = format!("file {}\nlength {len}\nSHA-256 {digest}\n", path.display());
    if prefix.starts_with(b"MZ") {
        let observed = super::pe_observation::observe_with_cancel(&prefix, complete, len, &|| false)?;
        report.push_str(&observed.text);
        if let Some(bits64) = pe_width(&prefix) {
            report.push_str(&direct_edge_text(&prefix, &observed.regions, bits64));
        }
        match super::dotnet_evidence::cli_evidence(&prefix, &|| false) {
            Ok(super::dotnet_evidence::CliText::Absent) => {}
            Ok(super::dotnet_evidence::CliText::Observed(text) | super::dotnet_evidence::CliText::Bounded(text)) => {
                report.push('\n');
                report.push_str(&text);
            }
            Err(()) => return Err("Overview cancelled".into()),
        }
        if let Some(text) = super::declared_records::go_buildinfo(&path)? {
            report.push_str(&text);
        }
    } else if prefix.starts_with(b"\x7fELF") {
        let observed = super::elf_observation::observe_with_cancel(&prefix, complete, len, &|| false)?;
        report.push_str(&observed.text);
        report.push_str(&super::field_records::elf_fields(&prefix));
        if let Some(bits64) = elf_width(&prefix) {
            report.push_str(&direct_edge_text(&prefix, &observed.regions, bits64));
        }
        if let Some(text) = super::declared_records::go_buildinfo(&path)? {
            report.push_str(&text);
        }
    } else if let Some(text) = super::field_records::class_file(&prefix) {
        report.push_str(&text);
    } else if super::image_mach::recognized(&prefix) {
        report.push_str(&super::image_mach::report(&prefix));
        if let Some(text) = super::declared_records::go_buildinfo(&path)? {
            report.push_str(&text);
        }
    } else if prefix.starts_with(b"\0asm") || prefix.starts_with(b"RIFF") || prefix.starts_with(b"RIFX") {
        report.push_str(&super::binary_observation::analyze(&prefix, complete, len));
        if prefix.starts_with(b"\0asm") {
            report.push_str(&super::field_records::wasm_names(&prefix));
        }
    } else if let Some(text) = super::dex::analyze_with_cancel(&prefix, complete, len, &|| false) {
        report.push_str(&text);
    } else if let Some(text) = super::model_artifact::analyze(&prefix, complete, len, path.extension().and_then(|value| value.to_str()) == Some("safetensors")) {
        report.push_str(&text);
    } else if prefix.starts_with(b"\x89PNG\r\n\x1a\n") {
        if complete {
            match super::image_png::decode_png(&prefix, &super::image_png::Limits::default()) {
                Ok(image) => report.push_str(&png_observation(&image)),
                Err(error) => report.push_str(&format!("PNG decoding stopped: {error}\n")),
            }
        } else {
            report.push_str("PNG signature is present. The file is longer than the examined prefix, so the image was not decoded.\n");
        }
    } else if let Some(text) = super::declared_records::sqlite_report(&prefix) {
        report.push_str(&text);
        if let Some(text) = super::field_records::sqlite_schema(&prefix) {
            report.push_str(&text);
        }
    } else if let Some(text) = super::declared_records::property_list(&prefix) {
        report.push_str(&text);
    } else if prefix.starts_with(b"PK\x03\x04") || prefix.starts_with(b"PK\x05\x06") {
        report.push_str(&super::declared_records::zip_report(&path)?);
        report.push_str(&classes_text(&path)?);
    } else if let Some(text) = super::field_records::shortcut(&prefix) {
        report.push_str(&text);
    } else if let Some(text) = super::field_records::firmware_volume(&prefix) {
        report.push_str(&text);
    } else if let Some(text) = super::declared_records::code_header(&prefix) {
        report.push_str(&text);
    } else if let Some(text) = super::declared_records::go_buildinfo(&path)? {
        report.push_str(&text);
    } else if let Some(kind) = super::js_evidence::node_kind(&path) {
        report.push_str(&super::js_evidence::observe(&prefix, kind, complete).text);
    } else {
        report.push_str("No PE, ELF, Mach-O, class, DEX, model, archive, database, property-list, shortcut, firmware-volume, WebAssembly, script, or RIFF header was identified in the examined bytes.\n");
    }
    if !complete && !(prefix.starts_with(b"PK\x03\x04") || prefix.starts_with(b"PK\x05\x06")) {
        report.push_str("\nThe structure report examined the first 4 MiB. Bytes after that prefix were hashed. An archive directory and a Go build-info marker are read from the whole file when that format is identified.\n");
    }
    Ok(report)
}

fn placed_output(path: &std::path::Path) -> Result<(&Path, String)> {
    let parent = path.parent().filter(|parent| !parent.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    if !parent.is_dir() {
        return Err("Output directory does not exist".into());
    }
    let name = path.file_name().and_then(|n| n.to_str()).ok_or("Output file name is invalid")?;
    if name.contains(['/', '\\']) || name == "." || name == ".." {
        return Err("Output file name is invalid".into());
    }
    Ok((parent, name.to_string()))
}

fn instruction_listing(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let output = output_arg(args, true)?.ok_or("Name a new output file")?;
    let (root, name) = placed_output(&output)?;
    let width = text(args, "width");
    let mut fields = vec![("path", s("subject")), ("output", s(&name))];
    if !width.is_empty() {
        fields.push(("width", s(&width)));
    }
    super::subject_reports::run_listing(root, &path, &obj(fields), &|| false)
}

fn container_marks(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let output = output_arg(args, true)?.ok_or("Name a new output file")?;
    let (root, name) = placed_output(&output)?;
    super::subject_reports::run_regions(root, &path, &obj(vec![("path", s("subject")), ("output", s(&name))]), &|| false)
}

fn packet_report(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let output = output_arg(args, true)?.ok_or("Name a new output file")?;
    let (root, name) = placed_output(&output)?;
    super::subject_reports::run_packets(root, &path, &obj(vec![("path", s("subject")), ("output", s(&name))]), &|| false)
}

fn query_bytes(args: &Json) -> Result<Vec<u8>> {
    let query = text(args, "query");
    if query.is_empty() {
        return Err("Name the bytes to find".into());
    }
    if text(args, "hex") == "true" {
        let hex: String = query.chars().filter(|c| !c.is_ascii_whitespace()).collect();
        if hex.len() % 2 != 0 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err("Hex query must be an even number of hex digits".into());
        }
        let mut out = Vec::with_capacity(hex.len() / 2);
        let bytes = hex.as_bytes();
        for pair in bytes.chunks(2) {
            out.push(u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap());
        }
        Ok(out)
    } else {
        Ok(query.into_bytes())
    }
}

fn byte_search(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let needle = query_bytes(args)?;
    let output = output_arg(args, false)?;
    let (mut file, _len) = open_file(&path)?;
    let mut writer = match &output {
        Some(path) => Some(std::fs::OpenOptions::new().write(true).create_new(true).open(path).map_err(|e| format!("Cannot create output: {e}"))?),
        None => None,
    };
    let mut window = vec![0u8; 65536 + needle.len()];
    let mut filled = 0usize;
    let mut file_at = 0u64;
    let mut found = 0u64;
    let mut shown = String::new();
    loop {
        if filled >= window.len() {
            return Err("Search window overflow".into());
        }
        let n = file.read(&mut window[filled..]).map_err(|e| e.to_string())?;
        filled += n;
        if filled < needle.len() {
            break;
        }
        let last = if n == 0 { filled } else { filled - needle.len() + 1 };
        let mut index = 0usize;
        while index + needle.len() <= last {
            if &window[index..index + needle.len()] == needle.as_slice() {
                let at = file_at + index as u64;
                found += 1;
                let line = format!("{at:#x}\n");
                if let Some(writer) = writer.as_mut() {
                    writer.write_all(line.as_bytes()).map_err(|e| e.to_string())?;
                }
                if (found as usize) <= INLINE_MATCHES {
                    shown.push_str(&line);
                }
                index += 1;
            } else {
                index += 1;
            }
        }
        if n == 0 {
            break;
        }
        let keep = filled - index;
        window.copy_within(index..filled, 0);
        file_at += index as u64;
        filled = keep;
    }
    if let Some(writer) = writer.as_mut() {
        writer.flush().map_err(|e| e.to_string())?;
    }
    let mut report = format!("matches {found}\n{shown}");
    if found as usize > INLINE_MATCHES {
        report.push_str(&format!("inline page stopped after {INLINE_MATCHES} matches\n"));
    }
    if let Some(path) = output {
        report.push_str(&format!("full match list written to {}\n", path.display()));
    }
    Ok(report)
}

fn text_strings(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let output = output_arg(args, false)?;
    let (mut file, _len) = open_file(&path)?;
    let mut writer = match &output {
        Some(path) => Some(std::fs::OpenOptions::new().write(true).create_new(true).open(path).map_err(|e| format!("Cannot create output: {e}"))?),
        None => None,
    };
    let mut buffer = [0u8; 65536];
    let mut run = Vec::new();
    let mut run_at = 0u64;
    let mut file_at = 0u64;
    let mut count = 0u64;
    let mut shown = String::new();
    let mut skip_run = false;
    let mut truncated_run = false;
    let finish = |run: &mut Vec<u8>, run_at: u64, count: &mut u64, shown: &mut String, writer: &mut Option<std::fs::File>| -> Result<()> {
        if run.len() >= 4 {
            *count += 1;
            let text = String::from_utf8_lossy(run);
            let line = format!("{run_at:#x} {text}\n");
            if let Some(writer) = writer.as_mut() {
                writer.write_all(line.as_bytes()).map_err(|e| e.to_string())?;
            }
            if (*count as usize) <= INLINE_MATCHES {
                shown.push_str(&line);
            }
        }
        run.clear();
        Ok(())
    };
    loop {
        io_stop()?;
        let n = file.read(&mut buffer).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        for (index, byte) in buffer[..n].iter().copied().enumerate() {
            if (0x20..0x7f).contains(&byte) {
                if skip_run {
                    continue;
                }
                if run.is_empty() {
                    run_at = file_at + index as u64;
                }
                if run.len() >= 4096 {
                    finish(&mut run, run_at, &mut count, &mut shown, &mut writer)?;
                    skip_run = true;
                    truncated_run = true;
                } else {
                    run.push(byte);
                }
            } else {
                skip_run = false;
                finish(&mut run, run_at, &mut count, &mut shown, &mut writer)?;
            }
        }
        file_at += n as u64;
    }
    finish(&mut run, run_at, &mut count, &mut shown, &mut writer)?;
    let mut report = format!("strings {count}\n{shown}");
    if truncated_run {
        report.push_str("A printable run was truncated at 4096 bytes.\n");
    }
    if count as usize > INLINE_MATCHES {
        report.push_str(&format!("inline page stopped after {INLINE_MATCHES} strings\n"));
    }
    if let Some(path) = output {
        report.push_str(&format!("full string list written to {}\n", path.display()));
    }
    Ok(report)
}

fn integer_arg(args: &Json, key: &str) -> Result<u64> {
    match get(args, key) {
        Num(value) | Str(value) if !value.is_empty() => value.parse::<u64>().map_err(|_| format!("{key} must be an integer")),
        _ => Err(format!("{key} must be an integer")),
    }
}

fn byte_range(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let offset = integer_arg(args, "offset")?;
    let length = integer_arg(args, "length")?;
    let output = output_arg(args, false)?;
    let (mut file, len) = open_file(&path)?;
    if offset > len || length > len - offset {
        return Err("The requested range extends past the end of the file".into());
    }
    file.seek(std::io::SeekFrom::Start(offset)).map_err(|e| e.to_string())?;
    let mut writer = match &output {
        Some(path) => Some(std::fs::OpenOptions::new().write(true).create_new(true).open(path).map_err(|e| format!("Cannot create output: {e}"))?),
        None => None,
    };
    let mut left = length;
    let mut at = offset;
    let mut shown = String::new();
    let mut buffer = [0u8; 4096];
    while left > 0 {
        let room = ((left as usize).min(buffer.len())) as usize;
        file.read_exact(&mut buffer[..room]).map_err(|e| e.to_string())?;
        let line = hex_line(at, &buffer[..room]);
        if let Some(writer) = writer.as_mut() {
            writer.write_all(line.as_bytes()).map_err(|e| e.to_string())?;
        }
        if shown.len() < 4096 * 4 {
            shown.push_str(&line);
        }
        at += room as u64;
        left -= room as u64;
    }
    let mut report = format!("range {offset:#x} length {length}\n{shown}");
    if length > 4096 {
        report.push_str("inline page shows the start of the range\n");
    }
    if let Some(path) = output {
        report.push_str(&format!("full range written to {}\n", path.display()));
    }
    Ok(report)
}

fn hex_line(at: u64, bytes: &[u8]) -> String {
    let mut line = format!("{at:#x} ");
    for byte in bytes {
        line.push_str(&format!("{byte:02x}"));
    }
    line.push('\n');
    line
}

fn held_prefix(args: &Json) -> Result<Vec<u8>> {
    let path = path_arg(args)?;
    let (_, _, prefix) = read_prefix(&path)?;
    Ok(prefix)
}

fn held_inspection_bytes(args: &Json, default_limit: u64) -> Result<Vec<u8>> {
    let path = path_arg(args)?;
    let limit = optional_u64(args, "max_file_bytes")?.unwrap_or(default_limit).clamp(64, 536_870_912);
    let (total, _, bytes) = read_limited(&path, limit, None)?;
    if total > limit {
        return Err(format!("The file is {total} bytes, over max_file_bytes {limit}. Raise max_file_bytes or inspect a smaller slice; no partial report."));
    }
    Ok(bytes)
}

fn pe_overlay_report(args: &Json) -> Result<String> {
    let bytes = held_inspection_bytes(args, 64 * 1024 * 1024)?;
    crate::overlay_pe::report(&bytes)
}

fn pe_unwind_ranges_report(args: &Json) -> Result<String> {
    let bytes = held_inspection_bytes(args, 64 * 1024 * 1024)?;
    crate::unwind_pe::report(&bytes, args)
}

fn macho_function_starts_report(args: &Json) -> Result<String> {
    let bytes = held_inspection_bytes(args, 512 * 1024 * 1024)?;
    crate::macho_function_starts::report(&bytes, args)
}

fn esp_nvs_report(args: &Json) -> Result<String> {
    let bytes = held_inspection_bytes(args, 64 * 1024 * 1024)?;
    crate::esp_nvs::report(&bytes, args)
}

fn mach_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    if !super::image_mach::recognized(&prefix) {
        return Err("No Mach-O or universal-image magic was identified.".into());
    }
    Ok(super::image_mach::report(&prefix))
}

fn certificate_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::certificates(&prefix).ok_or_else(|| "Not a PE image.".into())
}

fn delay_import_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::delay_imports(&prefix).ok_or_else(|| "Not a PE image.".into())
}

fn device_tree_report(args: &Json) -> Result<String> {
    use crate::evidence_bundle::admission;
    let max_file = bounded_u64(args, "max_file_bytes", 16 * 1024 * 1024, 40, 16 * 1024 * 1024)?;
    let max_nodes = bounded_u64(args, "max_nodes", 65_536, 1, 65_536)? as usize;
    let max_properties = bounded_u64(args, "max_properties", 262_144, 1, 262_144)? as usize;
    let max_depth = bounded_u64(args, "max_depth", 256, 1, 256)? as usize;
    let detail = match optional_text(args, "detail")?.unwrap_or("complete") {
        "complete" => true,
        "summary" => false,
        other => return Err(format!("detail {other} is not complete or summary")),
    };
    let path = path_arg(args)?;
    let path_text = text(args, "path");
    let (len, digest, bytes) = read_captured(&path, max_file, None, true, None)?;
    if bytes.len() as u64 != len {
        return Err(format!("devicetree file is {len} bytes, longer than max_file_bytes {max_file}. The tree was not returned."));
    }
    if bytes.len() < 40 || u32::from_be_bytes(bytes[0..4].try_into().unwrap()) != 0xd00d_feed {
        return Err(admission::unsupported_target(
            "inspect_devicetree",
            &path_text,
            "Not a flattened devicetree blob",
            admission::file_snapshot(&path_text),
        ));
    }
    let mut report = device_tree_from(&bytes, max_nodes, max_properties, max_depth, detail)?;
    report.push_str(&format!("\nSHA-256 {digest}."));
    Ok(report)
}

fn signing_block_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::signing_block(&prefix).ok_or_else(|| "No archive end record was found in the examined prefix.".into())
}

fn hardening_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::hardening(&prefix).ok_or_else(|| "Not a PE, ELF, or Mach-O image.".into())
}

fn class_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::field_records::class_file(&prefix).ok_or_else(|| "Not a class file.".into())
}

fn firmware_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::field_records::firmware_volume(&prefix).ok_or_else(|| "Not a firmware volume.".into())
}

fn property_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::declared_records::property_list(&prefix).ok_or_else(|| "Not a property list.".into())
}

fn archive_report(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let prefix = held_prefix(args)?;
    if !(prefix.starts_with(b"PK\x03\x04") || prefix.starts_with(b"PK\x05\x06")) {
        return Err("Not an archive.".into());
    }
    super::declared_records::zip_report(&path)
}

fn build_info(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    super::declared_records::go_buildinfo(&path)?.ok_or_else(|| "No Go build-info marker was found.".into())
}

fn model_report(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (len, _, prefix) = read_prefix(&path)?;
    let safe = path.extension().and_then(|value| value.to_str()) == Some("safetensors");
    super::model_artifact::analyze(&prefix, prefix.len() as u64 == len, len, safe).ok_or_else(|| "Not a model container.".into())
}

fn database_report(args: &Json) -> Result<String> {
    sqlite_report(args)
}

fn note_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    if !prefix.starts_with(b"\x7fELF") {
        return Err("Not an ELF image.".into());
    }
    let text = super::field_records::elf_fields(&prefix);
    if text.is_empty() { Err("ELF notes were not read.".into()) } else { Ok(text) }
}

fn wasm_report(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (len, _, prefix) = read_prefix(&path)?;
    if !prefix.starts_with(b"\0asm") {
        return Err("Not a WebAssembly module.".into());
    }
    let mut text = super::binary_observation::analyze(&prefix, prefix.len() as u64 == len, len);
    text.push_str(&super::field_records::wasm_names(&prefix));
    Ok(text)
}

fn dex_report(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (len, _, prefix) = read_prefix(&path)?;
    super::dex::analyze_with_cancel(&prefix, prefix.len() as u64 == len, len, &|| false).ok_or_else(|| "Not a DEX file.".into())
}

fn script_report(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (len, _, prefix) = read_prefix(&path)?;
    let kind = super::js_evidence::node_kind(&path).ok_or_else(|| "Not a script, package, or asar archive.".to_string())?;
    Ok(super::js_evidence::observe(&prefix, kind, prefix.len() as u64 == len).text)
}

fn managed_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    match super::dotnet_evidence::cli_evidence(&prefix, &|| false) {
        Ok(super::dotnet_evidence::CliText::Observed(text) | super::dotnet_evidence::CliText::Bounded(text)) => Ok(text),
        Ok(super::dotnet_evidence::CliText::Absent) => Err("No CLI header was found.".into()),
        Err(()) => Err("Managed inspection stopped.".into()),
    }
}

fn shortcut_evidence(args: &Json) -> Result<Json> {
    use crate::evidence_bundle::admission;
    let path = path_arg(args)?;
    if let Some(ancestor) = shortcut_linked_ancestor(&path) {
        return Err(shortcut_linked_ancestor_error(&ancestor));
    }
    let max_file_bytes = bounded_u64(args, "max_file_bytes", 1_048_576, 76, 16 * 1024 * 1024)?;
    let max_id_list_items = bounded_u64(args, "max_id_list_items", 256, 1, 4096)? as usize;
    let max_extra_data_blocks = bounded_u64(args, "max_extra_data_blocks", 64, 1, 1024)? as usize;
    let max_string_bytes = bounded_u64(args, "max_string_bytes", 65_536, 1, 1024 * 1024)? as usize;
    let path_text = text(args, "path").to_owned();
    let (length, sha256, bytes) = read_captured(&path, max_file_bytes, None, true, None)?;
    if length > max_file_bytes {
        return Err(format!("The shortcut is {length} bytes, above max_file_bytes {max_file_bytes}."));
    }
    if bytes.len() as u64 != length {
        return Err("The shortcut changed or exceeded its read budget; no completed evidence was produced.".into());
    }
    if let Some(header_size) = bytes.get(..4).and_then(|slice| <[u8; 4]>::try_from(slice).ok()).map(u32::from_le_bytes) {
        if header_size != 0x4C {
            return Err(admission::analysis_input(
                "inspect_windows_shortcut",
                vec![admission::issue(
                    admission::text_path(&["path"]),
                    "invalid_format",
                    Some(&format!("Selected artifact {path_text}: HeaderSize {header_size} is not 0x4C")),
                    None,
                    None,
                )],
                admission::file_snapshot(&path_text),
            ));
        }
    }

    let parameters = obj(vec![
        ("path", s(&path_text)),
        ("max_file_bytes", Num(max_file_bytes.to_string())),
        ("max_id_list_items", Num(max_id_list_items.to_string())),
        ("max_extra_data_blocks", Num(max_extra_data_blocks.to_string())),
        ("max_string_bytes", Num(max_string_bytes.to_string())),
    ]);
    let (normalized_result, locations, limitations) = shortcut_normalized_result(
        &bytes,
        &path_text,
        &sha256,
        length,
        max_id_list_items,
        max_extra_data_blocks,
        max_string_bytes,
    )?;

    let subject_identity = obj(vec![
        ("kind", s("file")),
        ("sha256", s(&sha256)),
        ("selection", Null),
        ("format", s("file")),
        ("architecture", Null),
    ]);
    let subject = obj(vec![
        ("identity", subject_identity.clone()),
        ("name", s(path.file_name().and_then(|name| name.to_str()).unwrap_or("artifact"))),
        ("local_path", s(&path_text)),
    ]);
    let provider = obj(vec![
        ("id", s("rea-windows-shortcut")),
        ("name", s("REA Windows shortcut parser")),
        ("version", s("1")),
    ]);
    let mut evidence = crate::evidence_bundle::create_evidence_record(
        subject,
        provider.clone(),
        "rea.analysis",
        "inspect_windows_shortcut",
        parameters.clone(),
        Null,
        normalized_result.clone(),
        "observed",
        "shipped-artifact",
        Null,
        limitations.clone(),
    )?;

    let semantic = obj(vec![
        ("subject", subject_identity),
        ("provider", provider),
        ("analysis_profile", Null),
        ("predicate_type", s("rea.analysis")),
        ("operation", s("inspect_windows_shortcut")),
        ("parameters", parameters),
        ("raw_result", Null),
        ("normalized_result", normalized_result),
        ("confidence", s("observed")),
        ("authority", s("shipped-artifact")),
        ("environment", Null),
        ("limitations", Arr(limitations.into_iter().map(|item| s(&item)).collect())),
        ("relationship_coverage", Null),
        ("locations", Arr(locations.clone())),
        ("evidence_links", Arr(Vec::new())),
    ]);
    let evidence_id = format!("ev_{}", crate::evidence_bundle::digest_json(&semantic)?);
    if let Obj(fields) = &mut evidence {
        fields.insert("locations".into(), Arr(locations));
        fields.insert("evidence_id".into(), s(&evidence_id));
    }
    Ok(evidence)
}

fn shortcut_report(args: &Json) -> Result<String> {
    shortcut_evidence(args).map(|evidence| evidence.string())
}

struct ShortcutWalk {
    offset: usize,
    issues: Vec<Json>,
    failing_offset: Option<usize>,
    stopped: bool,
    string_bytes: usize,
    max_string_bytes: usize,
    uncertain_local: bool,
    uncertain_network: bool,
    uncertain_suffix: bool,
    uncertain_environment: bool,
}

fn shortcut_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_le_bytes(bytes.get(offset..offset.checked_add(2)?)?.try_into().ok()?))
}

fn shortcut_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?))
}

fn shortcut_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_le_bytes(bytes.get(offset..offset.checked_add(8)?)?.try_into().ok()?))
}

fn shortcut_i32(bytes: &[u8], offset: usize) -> Option<i32> {
    Some(i32::from_le_bytes(bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?))
}

fn shortcut_num(value: usize) -> Json {
    Num(value.to_string())
}

fn shortcut_range(offset: usize, bytes: usize) -> Json {
    obj(vec![("offset", shortcut_num(offset)), ("bytes", shortcut_num(bytes))])
}

fn shortcut_note(walk: &mut ShortcutWalk, code: &str, offset: usize, message: impl Into<String>, stop: bool) {
    walk.issues.push(obj(vec![
        ("code", s(code)),
        ("offset", shortcut_num(offset)),
        ("message", s(&message.into())),
    ]));
    if walk.failing_offset.is_none() {
        walk.failing_offset = Some(offset);
    }
    if stop {
        walk.stopped = true;
    }
}

fn shortcut_charge(walk: &mut ShortcutWalk, bytes: usize) -> Result<()> {
    walk.string_bytes = walk.string_bytes.saturating_add(bytes);
    if walk.string_bytes > walk.max_string_bytes {
        Err(format!(
            "Shell Link strings exceed the {}-byte retained-text allowance",
            walk.max_string_bytes
        ))
    } else {
        Ok(())
    }
}

fn shortcut_fits(bytes: &[u8], offset: usize, size: usize) -> bool {
    offset <= bytes.len() && size <= bytes.len() - offset
}

fn shortcut_latin1(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| char::from(*byte)).collect()
}

fn shortcut_latin1_z(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|byte| *byte == 0).unwrap_or(bytes.len());
    shortcut_latin1(&bytes[..end])
}

fn shortcut_utf16(bytes: &[u8]) -> String {
    let units = bytes.chunks_exact(2).map(|pair| u16::from_le_bytes([pair[0], pair[1]])).collect::<Vec<_>>();
    String::from_utf16_lossy(&units)
}

fn shortcut_utf16_terminator(bytes: &[u8]) -> Option<usize> {
    bytes.windows(2).step_by(2).position(|pair| pair == [0, 0]).map(|index| index * 2)
}

fn shortcut_utf16_z(bytes: &[u8]) -> String {
    let end = shortcut_utf16_terminator(bytes).unwrap_or(bytes.len() - bytes.len() % 2);
    shortcut_utf16(&bytes[..end])
}

fn shortcut_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02X}")).collect()
}

fn shortcut_digest(bytes: &[u8]) -> Result<String> {
    let mut digest = super::incremental_digest::Digest::new();
    digest.update(bytes).map_err(|error| error.to_string())?;
    Ok(digest.finish())
}

fn shortcut_guid(bytes: &[u8], offset: usize) -> Option<String> {
    let d1 = shortcut_u32(bytes, offset)?;
    let d2 = shortcut_u16(bytes, offset + 4)?;
    let d3 = shortcut_u16(bytes, offset + 6)?;
    let d4 = bytes.get(offset + 8..offset + 10)?;
    let d5 = bytes.get(offset + 10..offset + 16)?;
    Some(format!("{d1:08X}-{d2:04X}-{d3:04X}-{}-{}", shortcut_hex(d4), shortcut_hex(d5)))
}

fn shortcut_iso_from_ticks(ticks: u64, epoch_ticks: u64) -> Option<String> {
    let unix_ms = (ticks / 10_000) as i128 - (epoch_ticks / 10_000) as i128;
    if !(-8_640_000_000_000_000i128..=8_640_000_000_000_000i128).contains(&unix_ms) {
        return None;
    }
    let days = unix_ms.div_euclid(86_400_000);
    let day_ms = unix_ms.rem_euclid(86_400_000);
    let z = days + 719_468;
    let era = if z >= 0 { z / 146_097 } else { (z - 146_096) / 146_097 };
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let mut year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = mp + if mp < 10 { 3 } else { -9 };
    year += i128::from(month <= 2);
    let hour = day_ms / 3_600_000;
    let minute = day_ms / 60_000 % 60;
    let second = day_ms / 1_000 % 60;
    let millis = day_ms % 1_000;
    Some(format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z"))
}

fn shortcut_filetime(raw: u64) -> Json {
    let iso = if raw == 0 { None } else { shortcut_iso_from_ticks(raw, 116_444_736_000_000_000) };
    obj(vec![("raw", s(&raw.to_string())), ("iso8601", iso.map_or(Null, |value| s(&value)))])
}

fn shortcut_named_bits(raw: u32, names: &[(u32, &str)]) -> Json {
    obj(vec![
        ("raw", Num(raw.to_string())),
        ("decoded", Arr(names.iter().filter(|(bit, _)| raw & bit != 0).map(|(_, name)| s(name)).collect())),
    ])
}

fn shortcut_header(bytes: &[u8]) -> Result<Json> {
    const CLSID: &[u8] = &[0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46];
    if bytes.len() < 76 || shortcut_u32(bytes, 0) != Some(76) || bytes.get(4..20) != Some(CLSID) {
        return Err("Not a shortcut.".into());
    }
    let link_flags = shortcut_u32(bytes, 20).ok_or("Not a shortcut.")?;
    let file_attributes = shortcut_u32(bytes, 24).ok_or("Not a shortcut.")?;
    let link_names = [
        (0x0000_0001, "HasLinkTargetIDList"), (0x0000_0002, "HasLinkInfo"),
        (0x0000_0004, "HasName"), (0x0000_0008, "HasRelativePath"),
        (0x0000_0010, "HasWorkingDir"), (0x0000_0020, "HasArguments"),
        (0x0000_0040, "HasIconLocation"), (0x0000_0080, "IsUnicode"),
        (0x0000_0100, "ForceNoLinkInfo"), (0x0000_0200, "HasExpString"),
        (0x0000_0400, "RunInSeparateProcess"), (0x0000_1000, "HasDarwinID"),
        (0x0000_2000, "RunAsUser"), (0x0000_4000, "HasExpIcon"),
        (0x0000_8000, "NoPidlAlias"), (0x0002_0000, "RunWithShimLayer"),
        (0x0004_0000, "ForceNoLinkTrack"), (0x0008_0000, "EnableTargetMetadata"),
        (0x0010_0000, "DisableLinkPathTracking"), (0x0020_0000, "DisableKnownFolderTracking"),
        (0x0040_0000, "DisableKnownFolderAlias"), (0x0080_0000, "AllowLinkToLink"),
        (0x0100_0000, "UnaliasOnSave"), (0x0200_0000, "PreferEnvironmentPath"),
        (0x0400_0000, "KeepLocalIDListForUNCTarget"),
    ];
    let attribute_names = [
        (0x0000_0001, "READONLY"), (0x0000_0002, "HIDDEN"), (0x0000_0004, "SYSTEM"),
        (0x0000_0010, "DIRECTORY"), (0x0000_0020, "ARCHIVE"), (0x0000_0080, "NORMAL"),
        (0x0000_0100, "TEMPORARY"), (0x0000_0200, "SPARSE_FILE"), (0x0000_0400, "REPARSE_POINT"),
        (0x0000_0800, "COMPRESSED"), (0x0000_1000, "OFFLINE"), (0x0000_2000, "NOT_CONTENT_INDEXED"),
        (0x0000_4000, "ENCRYPTED"),
    ];
    let show_raw = shortcut_u32(bytes, 60).ok_or("Not a shortcut.")?;
    let show_name = match show_raw { 3 => "maximized", 7 => "minimized", _ => "normal" };
    let hotkey_raw = shortcut_u16(bytes, 64).ok_or("Not a shortcut.")?;
    let modifier_bits = (hotkey_raw >> 8) as u8;
    let modifiers = [(0x01, "shift"), (0x02, "control"), (0x04, "alt")]
        .iter().filter(|(bit, _)| modifier_bits & bit != 0).map(|(_, name)| s(name)).collect::<Vec<_>>();
    let key = (hotkey_raw & 0xff) as u8;
    let virtual_key_name = if hotkey_raw == 0 { None } else {
        match key {
            0x90 => Some("NUMLOCK".to_owned()), 0x91 => Some("SCROLL".to_owned()),
            0x30..=0x39 => Some(char::from(key).to_string()),
            0x41..=0x5a => Some(char::from(key).to_string()),
            0x70..=0x87 => Some(format!("F{}", key - 0x6f)),
            _ => None,
        }
    };
    let hotkey = obj(vec![
        ("raw", Num(hotkey_raw.to_string())),
        ("modifiers", Arr(modifiers)),
        ("virtual_key", if hotkey_raw == 0 { Null } else { Num((key as u16).to_string()) }),
        ("virtual_key_name", virtual_key_name.map_or(Null, |name| s(&name))),
    ]);
    Ok(obj(vec![
        ("location", shortcut_range(0, 76)),
        ("header_size", Num("76".into())),
        ("clsid", s("00021401-0000-0000-C000-000000000046")),
        ("link_flags", shortcut_named_bits(link_flags, &link_names)),
        ("file_attributes", shortcut_named_bits(file_attributes, &attribute_names)),
        ("creation_time", shortcut_filetime(shortcut_u64(bytes, 28).ok_or("Not a shortcut.")?)),
        ("access_time", shortcut_filetime(shortcut_u64(bytes, 36).ok_or("Not a shortcut.")?)),
        ("write_time", shortcut_filetime(shortcut_u64(bytes, 44).ok_or("Not a shortcut.")?)),
        ("file_size", Num(shortcut_u32(bytes, 52).ok_or("Not a shortcut.")?.to_string())),
        ("icon_index", Num(shortcut_i32(bytes, 56).ok_or("Not a shortcut.")?.to_string())),
        ("show_command", obj(vec![("raw", Num(show_raw.to_string())), ("decoded", s(show_name))])),
        ("hotkey", hotkey),
    ]))
}

fn shortcut_decode_id_item(data: &[u8], offset: usize, size: usize) -> Result<Json> {
    let type_byte = data.first().copied().unwrap_or(0);
    let raw = || -> Result<Json> {
        Ok(obj(vec![
            ("kind", s("raw")),
            ("offset", shortcut_num(offset)),
            ("size", shortcut_num(size)),
            ("type_byte", Num(type_byte.to_string())),
            ("sha256", s(&shortcut_digest(data)?)),
        ]))
    };
    if type_byte == 0x1f && data.len() >= 18 {
        return Ok(obj(vec![
            ("kind", s("root_folder")),
            ("offset", shortcut_num(offset)),
            ("size", shortcut_num(size)),
            ("type_byte", Num(type_byte.to_string())),
            ("sort_index", Num(data[1].to_string())),
            ("folder_id", s(&shortcut_guid(data, 2).ok_or("Malformed root-folder item")?)),
        ]));
    }
    if type_byte == 0x2f && data.len() >= 2 {
        let name = shortcut_latin1_z(&data[1..]);
        if !name.is_empty() {
            return Ok(obj(vec![
                ("kind", s("volume")),
                ("offset", shortcut_num(offset)),
                ("size", shortcut_num(size)),
                ("type_byte", Num(type_byte.to_string())),
                ("name", s(&name)),
            ]));
        }
        return raw();
    }
    if type_byte & 0x70 == 0x30 && data.len() >= 14 {
        let name_data = &data[12..];
        let name = if type_byte & 0x04 != 0 { shortcut_utf16_z(name_data) } else { shortcut_latin1_z(name_data) };
        if name.is_empty() || name.chars().any(|character| ('\u{1}'..='\u{1f}').contains(&character)) {
            return raw();
        }
        return Ok(obj(vec![
            ("kind", s("file_entry")),
            ("offset", shortcut_num(offset)),
            ("size", shortcut_num(size)),
            ("type_byte", Num(type_byte.to_string())),
            ("entry_class", s(if type_byte & 0x01 != 0 { "directory" } else { "file" })),
            ("file_size", Num(shortcut_u32(data, 2).ok_or("Malformed file-entry item")?.to_string())),
            ("short_name", s(&name)),
        ]));
    }
    raw()
}

fn shortcut_parse_id_list(bytes: &[u8], walk: &mut ShortcutWalk, max_items: usize) -> Result<Option<Json>> {
    if !shortcut_fits(bytes, walk.offset, 2) {
        shortcut_note(walk, "truncated", walk.offset, "LinkTargetIDList size is truncated", true);
        return Ok(None);
    }
    let byte_size = shortcut_u16(bytes, walk.offset).unwrap_or(0) as usize;
    let start = walk.offset;
    if !shortcut_fits(bytes, walk.offset + 2, byte_size) {
        shortcut_note(walk, "truncated", walk.offset, "LinkTargetIDList overruns the file", true);
        return Ok(None);
    }
    let item_start = start + 2;
    let end = item_start + byte_size;
    let mut cursor = 0usize;
    let mut items = Vec::new();
    let mut terminated = false;
    let mut malformed = false;
    while cursor + 2 <= byte_size {
        let size = shortcut_u16(bytes, item_start + cursor).unwrap_or(0) as usize;
        if size == 0 {
            cursor += 2;
            if cursor < byte_size {
                shortcut_note(walk, "malformed_structure", item_start + cursor, "Bytes follow TerminalID inside the declared LinkTargetIDList", false);
            }
            terminated = true;
            break;
        }
        if size < 2 || cursor + size > byte_size {
            shortcut_note(walk, "malformed_structure", item_start + cursor, "ItemID size overruns the IDList", false);
            malformed = true;
            break;
        }
        if items.len() + 1 > max_items {
            return Err(format!("LinkTargetIDList declares more than the {max_items}-item allowance"));
        }
        let data = &bytes[item_start + cursor + 2..item_start + cursor + size];
        items.push(shortcut_decode_id_item(data, item_start + cursor, size)?);
        cursor += size;
    }
    if !terminated && !malformed {
        shortcut_note(walk, "malformed_structure", item_start + cursor, "LinkTargetIDList has no TerminalID inside its declared size", false);
    }
    walk.offset = end;
    Ok(Some(obj(vec![
        ("location", shortcut_range(start, 2 + byte_size)),
        ("byte_size", Num(byte_size.to_string())),
        ("item_count", shortcut_num(items.len())),
        ("items", Arr(items)),
    ])))
}

fn shortcut_read_ansi_at(view: &[u8], base: usize, offset: usize, field: usize, minimum: usize, walk: &mut ShortcutWalk) -> Result<Option<String>> {
    if offset == 0 {
        return Ok(None);
    }
    if offset < minimum || offset >= view.len() {
        shortcut_note(walk, "malformed_structure", base + field, "ANSI string offset is outside the data area", false);
        return Ok(None);
    }
    let slice = &view[offset..];
    let Some(end) = slice.iter().position(|byte| *byte == 0) else {
        shortcut_note(walk, "malformed_structure", base + offset, "ANSI string has no NUL terminator inside its structure", false);
        return Ok(None);
    };
    shortcut_charge(walk, end)?;
    Ok(Some(shortcut_latin1(&slice[..end])))
}

fn shortcut_read_utf16_at(view: &[u8], base: usize, offset: usize, field: usize, minimum: usize, walk: &mut ShortcutWalk) -> Result<Option<String>> {
    if offset == 0 {
        return Ok(None);
    }
    if offset < minimum || offset >= view.len() {
        shortcut_note(walk, "malformed_structure", base + field, "Unicode string offset is outside the data area", false);
        return Ok(None);
    }
    let slice = &view[offset..];
    let Some(end) = shortcut_utf16_terminator(slice) else {
        let code = if slice.len() % 2 == 1 { "odd_unicode_length" } else { "malformed_structure" };
        shortcut_note(walk, code, base + offset, "Unicode string has no NUL terminator inside its structure", false);
        return Ok(None);
    };
    shortcut_charge(walk, end)?;
    Ok(Some(shortcut_utf16(&slice[..end])))
}

fn shortcut_parse_volume(link_info: &[u8], base: usize, offset: usize, field: usize, walk: &mut ShortcutWalk) -> Result<Json> {
    if offset == 0 {
        return Ok(Null);
    }
    if !shortcut_fits(link_info, offset, 16) {
        shortcut_note(walk, "truncated", if offset < link_info.len() { base + offset } else { base + field }, "VolumeID is truncated", false);
        return Ok(Null);
    }
    let size = shortcut_u32(link_info, offset).unwrap_or(0) as usize;
    if size < 16 || !shortcut_fits(link_info, offset, size) {
        shortcut_note(walk, "block_size_overrun", base + offset, "VolumeID size overruns LinkInfo", false);
        return Ok(Null);
    }
    let volume = &link_info[offset..offset + size];
    let label_offset = shortcut_u32(volume, 12).unwrap_or(0) as usize;
    let unicode = label_offset == 0x14;
    if unicode && size < 20 {
        shortcut_note(walk, "truncated", base + offset + 16, "VolumeID ends before VolumeLabelOffsetUnicode", false);
    }
    let label = if unicode { None } else { shortcut_read_ansi_at(volume, base + offset, label_offset, 12, 16, walk)? };
    let label_unicode = if unicode && size >= 20 {
        shortcut_read_utf16_at(volume, base + offset, shortcut_u32(volume, 16).unwrap_or(0) as usize, 16, 20, walk)?
    } else { None };
    let drive_raw = shortcut_u32(volume, 4).unwrap_or(0);
    let drive_name = ["unknown", "no_root_dir", "removable", "fixed", "remote", "cdrom", "ramdisk"].get(drive_raw as usize).map(|name| s(name)).unwrap_or(Null);
    Ok(obj(vec![
        ("drive_type", obj(vec![("raw", Num(drive_raw.to_string())), ("name", drive_name)])),
        ("serial", s(&format!("{:08X}", shortcut_u32(volume, 8).unwrap_or(0)))),
        ("label", label.map_or(Null, |value| s(&value))),
        ("label_unicode", label_unicode.map_or(Null, |value| s(&value))),
    ]))
}

fn shortcut_selected_path_unreadable(ansi_offset: usize, ansi: &Option<String>, unicode_offset: usize, unicode: &Option<String>) -> bool {
    (unicode_offset != 0 && unicode.is_none()) || (unicode.is_none() && ansi_offset != 0 && ansi.is_none())
}

fn shortcut_parse_network(link_info: &[u8], base: usize, offset: usize, field: usize, walk: &mut ShortcutWalk) -> Result<Json> {
    if offset == 0 {
        return Ok(Null);
    }
    if !shortcut_fits(link_info, offset, 20) {
        shortcut_note(walk, "truncated", if offset < link_info.len() { base + offset } else { base + field }, "CommonNetworkRelativeLink is truncated", false);
        return Ok(Null);
    }
    let size = shortcut_u32(link_info, offset).unwrap_or(0) as usize;
    if size < 20 || !shortcut_fits(link_info, offset, size) {
        shortcut_note(walk, "block_size_overrun", base + offset, "CommonNetworkRelativeLink size overruns LinkInfo", false);
        return Ok(Null);
    }
    let block = &link_info[offset..offset + size];
    let flags = shortcut_u32(block, 4).unwrap_or(0);
    let valid_device = flags & 1 != 0;
    let valid_net_type = flags & 2 != 0;
    let net_offset = shortcut_u32(block, 8).unwrap_or(0) as usize;
    let device_offset = if valid_device { shortcut_u32(block, 12).unwrap_or(0) as usize } else { 0 };
    let declares_unicode = net_offset > 0x14;
    if declares_unicode && size < 0x1c {
        shortcut_note(walk, "truncated", base + offset + 20, "CommonNetworkRelativeLink ends before its declared Unicode offsets", false);
    }
    let unicode = declares_unicode && size >= 0x1c;
    let net_unicode_offset = if unicode { shortcut_u32(block, 20).unwrap_or(0) as usize } else { 0 };
    let device_unicode_offset = if unicode && valid_device { shortcut_u32(block, 24).unwrap_or(0) as usize } else { 0 };
    let data_offset = if unicode { 0x1c } else { 0x14 };
    let net_name = shortcut_read_ansi_at(block, base + offset, net_offset, 8, data_offset, walk)?;
    let net_name_unicode = shortcut_read_utf16_at(block, base + offset, net_unicode_offset, 20, data_offset, walk)?;
    let device_name = shortcut_read_ansi_at(block, base + offset, device_offset, 12, data_offset, walk)?;
    let device_name_unicode = shortcut_read_utf16_at(block, base + offset, device_unicode_offset, 24, data_offset, walk)?;
    walk.uncertain_network |= (declares_unicode && !unicode) || shortcut_selected_path_unreadable(net_offset, &net_name, net_unicode_offset, &net_name_unicode);
    Ok(obj(vec![
        ("net_name", net_name.map_or(Null, |value| s(&value))),
        ("net_name_unicode", net_name_unicode.map_or(Null, |value| s(&value))),
        ("device_name", device_name.map_or(Null, |value| s(&value))),
        ("device_name_unicode", device_name_unicode.map_or(Null, |value| s(&value))),
        ("network_provider_type", if valid_net_type { Num(shortcut_u32(block, 16).unwrap_or(0).to_string()) } else { Null }),
    ]))
}

fn shortcut_parse_link_info(bytes: &[u8], walk: &mut ShortcutWalk) -> Result<Option<Json>> {
    if !shortcut_fits(bytes, walk.offset, 8) {
        shortcut_note(walk, "truncated", walk.offset, "LinkInfo is truncated", true);
        return Ok(None);
    }
    let start = walk.offset;
    let size = shortcut_u32(bytes, start).unwrap_or(0) as usize;
    if size < 0x1c || !shortcut_fits(bytes, start, size) {
        shortcut_note(walk, "block_size_overrun", start, "LinkInfo size overruns the file", true);
        return Ok(None);
    }
    let view = &bytes[start..start + size];
    let header_size = shortcut_u32(view, 4).unwrap_or(0) as usize;
    let declares_unicode = header_size >= 0x24;
    if header_size > size || (header_size != 0x1c && !declares_unicode) {
        shortcut_note(walk, "malformed_structure", start + 4, format!("LinkInfoHeaderSize {header_size} must be 0x1C or at least 0x24 and fit within LinkInfoSize ({size})"), false);
    }
    let flags = shortcut_u32(view, 8).unwrap_or(0);
    let volume_offset = shortcut_u32(view, 12).unwrap_or(0) as usize;
    let local_offset = shortcut_u32(view, 16).unwrap_or(0) as usize;
    let network_offset = shortcut_u32(view, 20).unwrap_or(0) as usize;
    let suffix_offset = shortcut_u32(view, 24).unwrap_or(0) as usize;
    let has_unicode_offsets = declares_unicode && size >= 0x24;
    let local_unicode_offset = if has_unicode_offsets { shortcut_u32(view, 28).unwrap_or(0) as usize } else { 0 };
    let suffix_unicode_offset = if has_unicode_offsets { shortcut_u32(view, 32).unwrap_or(0) as usize } else { 0 };
    let string_offset = header_size.max(0x1c);
    let volume = if flags & 1 != 0 { shortcut_parse_volume(view, start, volume_offset, 12, walk)? } else { Null };
    let local_base_path = if flags & 1 != 0 { shortcut_read_ansi_at(view, start, local_offset, 16, string_offset, walk)? } else { None };
    let local_base_path_unicode = if flags & 1 != 0 { shortcut_read_utf16_at(view, start, local_unicode_offset, 28, string_offset, walk)? } else { None };
    let network = if flags & 2 != 0 { shortcut_parse_network(view, start, network_offset, 20, walk)? } else { Null };
    let common_path_suffix = shortcut_read_ansi_at(view, start, suffix_offset, 24, string_offset, walk)?;
    let common_path_suffix_unicode = shortcut_read_utf16_at(view, start, suffix_unicode_offset, 32, string_offset, walk)?;
    walk.uncertain_local |= flags & 1 != 0 && shortcut_selected_path_unreadable(local_offset, &local_base_path, local_unicode_offset, &local_base_path_unicode);
    walk.uncertain_suffix |= shortcut_selected_path_unreadable(suffix_offset, &common_path_suffix, suffix_unicode_offset, &common_path_suffix_unicode);
    walk.uncertain_network |= flags & 2 != 0 && network_offset != 0 && network == Null;
    walk.offset += size;
    Ok(Some(obj(vec![
        ("location", shortcut_range(start, size)),
        ("header_size", shortcut_num(header_size)),
        ("flags", obj(vec![
            ("raw", Num(flags.to_string())),
            ("volume_id_and_local_base_path", Bool(flags & 1 != 0)),
            ("common_network_relative_link_and_path_suffix", Bool(flags & 2 != 0)),
        ])),
        ("volume", volume),
        ("local_base_path", local_base_path.map_or(Null, |value| s(&value))),
        ("local_base_path_unicode", local_base_path_unicode.map_or(Null, |value| s(&value))),
        ("common_network_relative_link", network),
        ("common_path_suffix", common_path_suffix.map_or(Null, |value| s(&value))),
        ("common_path_suffix_unicode", common_path_suffix_unicode.map_or(Null, |value| s(&value))),
    ])))
}

fn shortcut_parse_string_field(bytes: &[u8], walk: &mut ShortcutWalk, unicode: bool, label: &str) -> Result<Option<Json>> {
    let offset = walk.offset;
    let payload_offset = offset.saturating_add(2);
    let Some(count) = shortcut_u16(bytes, offset).map(usize::from) else {
        shortcut_note(walk, "truncated", offset, format!("{label} CountCharacters is truncated"), true);
        return Ok(None);
    };
    let payload_bytes = count.saturating_mul(if unicode { 2 } else { 1 });
    if !shortcut_fits(bytes, payload_offset, payload_bytes) {
        let odd = unicode && bytes.len().saturating_sub(payload_offset) % 2 == 1;
        shortcut_note(
            walk,
            if odd { "odd_unicode_length" } else { "truncated" },
            offset,
            format!("{label} string bytes are truncated"),
            true,
        );
        return Ok(None);
    }
    if label != "COMMAND_LINE_ARGUMENTS" && count > 260 {
        shortcut_note(walk, "malformed_structure", offset, format!("{label} declares {count} characters, above the 260-character StringData limit"), false);
    }
    shortcut_charge(walk, payload_bytes)?;
    let payload = &bytes[payload_offset..payload_offset + payload_bytes];
    let value = if unicode { shortcut_utf16(payload) } else { shortcut_latin1(payload) };
    walk.offset = payload_offset + payload_bytes;
    Ok(Some(obj(vec![
        ("encoding", s(if unicode { "unicode" } else { "ansi" })),
        ("count_characters", Num(count.to_string())),
        ("byte_length", shortcut_num(payload_bytes)),
        ("value", s(&value)),
        ("location", shortcut_range(offset, 2 + payload_bytes)),
    ])))
}

fn shortcut_uuid_v1(bytes: &[u8], offset: usize) -> Json {
    let Some(time_hi_version) = shortcut_u16(bytes, offset + 6) else { return Null; };
    if time_hi_version >> 12 != 1 || bytes.get(offset + 8).is_none_or(|byte| byte & 0xc0 != 0x80) {
        return Null;
    }
    let (Some(time_low), Some(time_mid)) = (shortcut_u32(bytes, offset), shortcut_u16(bytes, offset + 4)) else { return Null; };
    let timestamp = (((time_hi_version & 0x0fff) as u64) << 48) | ((time_mid as u64) << 32) | time_low as u64;
    let Some(node) = bytes.get(offset + 10..offset + 16) else { return Null; };
    let mac = node.iter().map(|byte| format!("{byte:02x}")).collect::<Vec<_>>().join(":");
    obj(vec![
        ("evidence_kind", s("derived")),
        ("version", Num("1".into())),
        ("mac", s(&mac)),
        ("timestamp_iso8601", shortcut_iso_from_ticks(timestamp, 0x01b2_1dd2_1381_4000).map_or(Null, |value| s(&value))),
        ("timestamp_100ns", s(&timestamp.to_string())),
    ])
}

fn shortcut_extra_signature_name(signature: u32) -> Json {
    let name = match signature {
        0xa000_0001 => "EnvironmentVariableDataBlock",
        0xa000_0002 => "ConsoleDataBlock",
        0xa000_0003 => "TrackerDataBlock",
        0xa000_0004 => "ConsoleFEDataBlock",
        0xa000_0005 => "SpecialFolderDataBlock",
        0xa000_0006 => "DarwinDataBlock",
        0xa000_0007 => "IconEnvironmentDataBlock",
        0xa000_0008 => "ShimDataBlock",
        0xa000_0009 => "PropertyStoreDataBlock",
        0xa000_000b => "KnownFolderDataBlock",
        0xa000_000c => "VistaAndAboveIDListDataBlock",
        _ => return Null,
    };
    s(name)
}

fn shortcut_raw_extra(payload: &[u8]) -> Result<Json> {
    Ok(obj(vec![
        ("kind", s("raw")),
        ("bytes", shortcut_num(payload.len())),
        ("sha256", s(&shortcut_digest(payload)?)),
    ]))
}

fn shortcut_decode_extra(signature: u32, payload: &[u8], offset: usize, walk: &mut ShortcutWalk) -> Result<Json> {
    let fixed_payload = match signature {
        0xa000_0001 | 0xa000_0007 => Some(780usize),
        0xa000_0003 => Some(88),
        0xa000_0004 => Some(4),
        0xa000_0005 => Some(8),
        0xa000_000b => Some(20),
        _ => None,
    };
    let environment = signature == 0xa000_0001;
    if let Some(expected) = fixed_payload.filter(|expected| *expected != payload.len()) {
        walk.uncertain_environment |= environment;
        shortcut_note(
            walk,
            if payload.len() < expected { "truncated" } else { "malformed_structure" },
            offset,
            format!("{} requires a {}-byte block, got {} bytes", shortcut_extra_signature_name(signature).text().unwrap_or("ExtraData block"), expected + 8, payload.len() + 8),
            false,
        );
        return shortcut_raw_extra(payload);
    }
    if environment || signature == 0xa000_0007 {
        let target_ansi = shortcut_latin1_z(&payload[..260]);
        let target_unicode = shortcut_utf16_z(&payload[260..780]);
        shortcut_charge(walk, target_ansi.len() + target_unicode.encode_utf16().count() * 2)?;
        return Ok(obj(vec![
            ("kind", s(if environment { "environment_variable" } else { "icon_environment" })),
            ("target_ansi", s(&target_ansi)),
            ("target_unicode", s(&target_unicode)),
        ]));
    }
    if signature == 0xa000_0003 {
        let length = shortcut_u32(payload, 0).unwrap_or(0);
        let version = shortcut_u32(payload, 4).unwrap_or(0);
        if length != 0x58 || version != 0 {
            shortcut_note(walk, "malformed_structure", offset, format!("TrackerDataBlock header is unsupported (Length 0x{length:x}, Version {version})"), false);
            return shortcut_raw_extra(payload);
        }
        let machine_id = shortcut_latin1_z(&payload[8..24]);
        shortcut_charge(walk, machine_id.len())?;
        let droid = [shortcut_guid(payload, 24).ok_or("Malformed TrackerDataBlock")?, shortcut_guid(payload, 40).ok_or("Malformed TrackerDataBlock")?];
        let birth = [shortcut_guid(payload, 56).ok_or("Malformed TrackerDataBlock")?, shortcut_guid(payload, 72).ok_or("Malformed TrackerDataBlock")?];
        let droid_uuid = [shortcut_uuid_v1(payload, 24), shortcut_uuid_v1(payload, 40)];
        let birth_uuid = [shortcut_uuid_v1(payload, 56), shortcut_uuid_v1(payload, 72)];
        return Ok(obj(vec![
            ("kind", s("tracker")),
            ("machine_id", s(&machine_id)),
            ("droid", Arr(droid.iter().map(|value| s(value)).collect())),
            ("birth_droid", Arr(birth.iter().map(|value| s(value)).collect())),
            ("droid_uuid_v1", Arr(droid_uuid.into_iter().collect())),
            ("birth_droid_uuid_v1", Arr(birth_uuid.into_iter().collect())),
        ]));
    }
    if signature == 0xa000_0004 {
        return Ok(obj(vec![
            ("kind", s("console_fe")),
            ("code_page", Num(shortcut_u32(payload, 0).unwrap_or(0).to_string())),
        ]));
    }
    if signature == 0xa000_0005 {
        return Ok(obj(vec![
            ("kind", s("special_folder")),
            ("folder_id", Num(shortcut_u32(payload, 0).unwrap_or(0).to_string())),
            ("item_offset", Num(shortcut_u32(payload, 4).unwrap_or(0).to_string())),
        ]));
    }
    if signature == 0xa000_000b {
        return Ok(obj(vec![
            ("kind", s("known_folder")),
            ("folder_id", s(&shortcut_guid(payload, 0).ok_or("Malformed KnownFolderDataBlock")?)),
            ("item_offset", Num(shortcut_u32(payload, 16).unwrap_or(0).to_string())),
        ]));
    }
    if signature == 0xa000_0008 && payload.len() < 128 {
        shortcut_note(walk, "malformed_structure", offset, "ShimDataBlock payload is shorter than 128 bytes", false);
    }
    if signature == 0xa000_0009 && payload.len() >= 4 {
        return Ok(obj(vec![
            ("kind", s("property_store")),
            ("bytes", shortcut_num(payload.len())),
            ("sha256", s(&shortcut_digest(payload)?)),
        ]));
    }
    shortcut_raw_extra(payload)
}

fn shortcut_parse_extra_data(bytes: &[u8], walk: &mut ShortcutWalk, max_blocks: usize) -> Result<Json> {
    let mut blocks = Vec::new();
    let mut terminal_offset = None;
    while walk.offset < bytes.len() {
        if !shortcut_fits(bytes, walk.offset, 4) {
            shortcut_note(walk, "truncated", walk.offset, "ExtraData is truncated before a block size", true);
            break;
        }
        let start = walk.offset;
        let size = shortcut_u32(bytes, start).unwrap_or(0) as usize;
        if size < 4 {
            terminal_offset = Some(start);
            walk.offset += 4;
            break;
        }
        if size < 8 {
            shortcut_note(walk, "malformed_structure", start, format!("ExtraData block size {size} is below 8 bytes"), false);
            break;
        }
        let signature = if shortcut_fits(bytes, start, 8) { shortcut_u32(bytes, start + 4) } else { None };
        if signature.is_none() || !shortcut_fits(bytes, start, size) {
            walk.uncertain_environment |= signature == Some(0xa000_0001);
            shortcut_note(walk, "block_size_overrun", start, "ExtraData block overruns the file", true);
            break;
        }
        if blocks.len() + 1 > max_blocks {
            return Err(format!("ExtraData declares more than the {max_blocks}-block allowance"));
        }
        let signature = signature.unwrap_or(0);
        let payload = &bytes[start + 8..start + size];
        let decoded = shortcut_decode_extra(signature, payload, start, walk)?;
        blocks.push(obj(vec![
            ("offset", shortcut_num(start)),
            ("size", shortcut_num(size)),
            ("signature", Num(signature.to_string())),
            ("signature_name", shortcut_extra_signature_name(signature)),
            ("decoded", decoded),
        ]));
        walk.offset += size;
    }
    if !blocks.is_empty() && terminal_offset.is_none() {
        shortcut_note(walk, "truncated", walk.offset, "ExtraData TerminalBlock is absent", false);
    }
    Ok(obj(vec![
        ("blocks", Arr(blocks)),
        ("terminal_offset", terminal_offset.map_or(Null, shortcut_num)),
    ]))
}

fn shortcut_parse_string_data(bytes: &[u8], walk: &mut ShortcutWalk, flags: u32) -> Result<Json> {
    let unicode = flags & 0x80 != 0;
    let mut fields = vec![
        ("name", Null),
        ("relative_path", Null),
        ("working_dir", Null),
        ("arguments", Null),
        ("icon_location", Null),
    ];
    for (bit, key, label) in [
        (0x04u32, "name", "NAME_STRING"),
        (0x08, "relative_path", "RELATIVE_PATH"),
        (0x10, "working_dir", "WORKING_DIR"),
        (0x20, "arguments", "COMMAND_LINE_ARGUMENTS"),
        (0x40, "icon_location", "ICON_LOCATION"),
    ] {
        if flags & bit == 0 || walk.stopped {
            continue;
        }
        let value = shortcut_parse_string_field(bytes, walk, unicode, label)?.unwrap_or(Null);
        if let Some((_, slot)) = fields.iter_mut().find(|(name, _)| *name == key) {
            *slot = value;
        }
        if walk.stopped {
            break;
        }
    }
    Ok(obj(fields))
}

fn shortcut_field<'a>(value: &'a Json, key: &str) -> Option<&'a Json> {
    match value {
        Obj(fields) => fields.get(key),
        _ => None,
    }
}

fn shortcut_field_text<'a>(value: &'a Json, key: &str) -> Option<&'a str> {
    shortcut_field(value, key).and_then(|value| value.text().ok())
}

#[derive(Clone)]
struct ShortcutRecordedPath {
    path: Option<String>,
    ansi: bool,
    unicode: bool,
    extension: Option<String>,
}

fn shortcut_is_ascii(text: &str) -> bool {
    text.chars().all(|character| character <= '\u{7f}')
}

fn shortcut_extension(path: &str, ansi: bool) -> Option<String> {
    if path.is_empty() {
        return None;
    }
    let normalized = path.replace('/', "\\");
    let name = normalized.rsplit('\\').next().unwrap_or(&normalized);
    let dot = name.rfind('.')?;
    if dot == 0 || dot + 1 == name.len() {
        return None;
    }
    let extension = &name[dot..];
    if ansi && !shortcut_is_ascii(extension) {
        None
    } else {
        Some(extension.to_lowercase())
    }
}

fn shortcut_recorded_path(path: &str, ansi: bool) -> ShortcutRecordedPath {
    let non_ascii = !shortcut_is_ascii(path);
    ShortcutRecordedPath {
        path: Some(path.to_owned()),
        ansi: ansi && non_ascii,
        unicode: !ansi && non_ascii,
        extension: shortcut_extension(path, ansi),
    }
}

fn shortcut_normalize_path(path: &str) -> String {
    let folded = path.replace('/', "\\").to_lowercase();
    if folded.starts_with("\\\\?\\") || folded.starts_with("\\\\.\\") {
        return folded;
    }
    let unc = folded.starts_with("\\\\");
    let drive = folded.as_bytes().get(1) == Some(&b':') && folded.as_bytes().get(2) == Some(&(b'\\' as u8));
    if !unc && !drive {
        return folded;
    }
    let parts = folded[if unc { 2 } else { 0 }..].split('\\').filter(|part| !part.is_empty()).collect::<Vec<_>>();
    let root_count = if unc { 2 } else { 1 };
    let mut root = parts.iter().take(root_count).copied().collect::<Vec<_>>();
    let mut segments: Vec<&str> = Vec::new();
    for part in parts.iter().skip(root_count) {
        if *part == "." {
            continue;
        }
        if *part == ".." {
            segments.pop();
        } else {
            segments.push(part);
        }
    }
    if unc {
        root.extend(segments);
        format!("\\\\{}", root.join("\\"))
    } else {
        let drive = root.pop().unwrap_or("");
        format!("{drive}\\{}", segments.join("\\"))
    }
}

fn shortcut_is_full_path(path: &str) -> bool {
    let folded = path.replace('/', "\\").to_lowercase();
    (folded.as_bytes().get(1) == Some(&b':') && folded.as_bytes().get(2) == Some(&(b'\\' as u8)))
        || folded.starts_with("\\\\")
}

fn shortcut_has_unexpanded_variable(path: &str) -> bool {
    let mut from = 0usize;
    while let Some(start) = path[from..].find('%') {
        let start = from + start;
        let Some(end_rel) = path[start + 1..].find('%') else { return false; };
        let end = start + 1 + end_rel;
        let name = &path[start + 1..end];
        if !name.is_empty() && !name.contains('\\') && !name.contains('/') {
            return true;
        }
        from = end + 1;
        if from >= path.len() {
            return false;
        }
    }
    false
}

fn shortcut_paths_differ(left: &ShortcutRecordedPath, right: &ShortcutRecordedPath) -> Option<bool> {
    let (Some(left_path), Some(right_path)) = (&left.path, &right.path) else { return None; };
    if (left.ansi || right.ansi) && (left.unicode || right.unicode) {
        return None;
    }
    if !left.ansi && !right.ansi {
        return Some(shortcut_normalize_path(left_path) != shortcut_normalize_path(right_path));
    }
    if left_path == right_path {
        return Some(false);
    }
    match (shortcut_ascii_tail(left_path), shortcut_ascii_tail(right_path)) {
        (Some((left_prefix, left_name)), Some((right_prefix, right_name))) if left_prefix == right_prefix => {
            Some(left_name.to_lowercase() != right_name.to_lowercase())
        }
        _ => None,
    }
}

fn shortcut_ascii_tail(path: &str) -> Option<(&str, &str)> {
    let at = path.rfind(|character| character == '\\' || character == '/').map_or(0, |index| index + 1);
    let name = &path[at..];
    if !name.is_empty() && name != "." && name != ".." && shortcut_is_ascii(name) {
        Some((&path[..at], name))
    } else {
        None
    }
}

fn shortcut_target_paths(report: &Json, walk: &ShortcutWalk) -> Vec<ShortcutRecordedPath> {
    let mut values = Vec::new();
    if let Some(info) = shortcut_field(report, "link_info") {
        if !walk.uncertain_suffix {
            let suffix_unicode = shortcut_field_text(info, "common_path_suffix_unicode");
            let suffix_ansi = shortcut_field_text(info, "common_path_suffix");
            let (suffix, suffix_is_ansi) = suffix_unicode.map(|value| (Some(value), false)).unwrap_or((suffix_ansi, true));
            let mut add_base = |base: Option<&str>, base_is_ansi: bool| {
                let Some(base) = base else { return; };
                if suffix.is_none_or(|suffix| !suffix.is_empty()) || !base.is_empty() {
                    if let Some(suffix) = suffix {
                        if !suffix.is_empty() {
                            let mut record = shortcut_recorded_path("", base_is_ansi || suffix_is_ansi);
                            if base_is_ansi || suffix_is_ansi {
                                record.path = None;
                                record.ansi = base_is_ansi || suffix_is_ansi;
                                record.unicode = !base_is_ansi && !suffix_is_ansi;
                                record.extension = shortcut_extension(suffix, suffix_is_ansi);
                            } else {
                                let joined = format!("{}\\{}", base.trim_end_matches('\\'), suffix.trim_start_matches('\\'));
                                record = shortcut_recorded_path(&joined, false);
                            }
                            values.push(record);
                        } else {
                            values.push(shortcut_recorded_path(base, base_is_ansi));
                        }
                    } else if !base.is_empty() {
                        values.push(shortcut_recorded_path(base, base_is_ansi));
                    }
                }
            };
            if !walk.uncertain_local {
                let local_unicode = shortcut_field_text(info, "local_base_path_unicode");
                let local_ansi = shortcut_field_text(info, "local_base_path");
                add_base(local_unicode.or(local_ansi), local_unicode.is_none());
            }
            if !walk.uncertain_network {
                if let Some(network) = shortcut_field(info, "common_network_relative_link") {
                    let net_unicode = shortcut_field_text(network, "net_name_unicode");
                    let net_ansi = shortcut_field_text(network, "net_name");
                    add_base(net_unicode.or(net_ansi), net_unicode.is_none());
                }
            }
        }
    }
    if let Some(relative) = shortcut_field(report, "string_data").and_then(|data| shortcut_field(data, "relative_path")) {
        if let Some(value) = shortcut_field_text(relative, "value") {
            values.push(shortcut_recorded_path(value, shortcut_field_text(relative, "encoding") == Some("ansi")));
        }
    }
    if let Some(items) = shortcut_field(report, "id_list").and_then(|list| shortcut_field(list, "items")) {
        if let Arr(items) = items {
            if let Some(file) = items.iter().rev().find(|item| shortcut_field_text(item, "kind") == Some("file_entry")) {
                if let Some(name) = shortcut_field_text(file, "short_name") {
                    let ansi = shortcut_field(file, "type_byte").and_then(|value| match value { Num(raw) => raw.parse::<u32>().ok(), _ => None }).is_none_or(|kind| kind & 4 == 0);
                    values.push(shortcut_recorded_path(name, ansi));
                }
            }
        }
    }
    if let Some(blocks) = shortcut_field(report, "extra_data").and_then(|data| shortcut_field(data, "blocks")) {
        if let Arr(blocks) = blocks {
            for block in blocks {
                let Some(decoded) = shortcut_field(block, "decoded") else { continue; };
                if shortcut_field_text(decoded, "kind") != Some("environment_variable") {
                    continue;
                }
                let unicode = shortcut_field_text(decoded, "target_unicode").filter(|value| !value.is_empty());
                let ansi = shortcut_field_text(decoded, "target_ansi").filter(|value| !value.is_empty());
                if let Some(path) = unicode.or(ansi) {
                    values.push(shortcut_recorded_path(path, unicode.is_none()));
                }
            }
        }
    }
    values
}

fn shortcut_icon_differs(icon: Option<&Json>, targets: &[ShortcutRecordedPath]) -> Option<bool> {
    let icon = icon?;
    let text = shortcut_field_text(icon, "value")?;
    if !shortcut_is_full_path(text) || shortcut_has_unexpanded_variable(text) {
        return None;
    }
    let encoding_ansi = shortcut_field_text(icon, "encoding") == Some("ansi");
    let icon_path = shortcut_recorded_path(text, encoding_ansi);
    let full_targets = targets.iter().filter(|target| target.path.as_deref().is_none_or(shortcut_is_full_path)).collect::<Vec<_>>();
    let differences = full_targets.iter().map(|target| {
        if target.path.as_deref().is_some_and(shortcut_has_unexpanded_variable) { None }
        else { shortcut_paths_differ(target, &icon_path) }
    }).collect::<Vec<_>>();
    if differences.contains(&Some(false)) {
        Some(false)
    } else if differences.is_empty() || differences.contains(&None) {
        None
    } else {
        Some(true)
    }
}

fn shortcut_observations(report: &Json, flags: u32, walk: &ShortcutWalk) -> Json {
    let arguments = shortcut_field(report, "string_data").and_then(|data| shortcut_field(data, "arguments"));
    let argument_text = arguments.and_then(|value| shortcut_field_text(value, "value"));
    let arguments_declared = flags & 0x20 != 0;
    let argument_value: Option<&str> = argument_text.or(if arguments_declared { None } else { Some("") });
    let target_paths = shortcut_target_paths(report, walk);
    let path_unknown = walk.uncertain_local || walk.uncertain_network || walk.uncertain_suffix || walk.uncertain_environment;
    let icon = shortcut_field(report, "string_data").and_then(|data| shortcut_field(data, "icon_location"));
    let icon_difference = shortcut_icon_differs(icon, &target_paths);
    let target_extension = if path_unknown { None } else { target_paths.first().and_then(|path| path.extension.as_deref()) };
    obj(vec![
        ("observations", Arr(vec![
            obj(vec![("kind", s("arguments_present")), ("evidence_kind", s("derived")), ("value", argument_value.map_or(Null, |value| Bool(!value.is_empty())))]),
            obj(vec![("kind", s("argument_length")), ("evidence_kind", s("derived")), ("characters", argument_value.map_or(Null, |value| shortcut_num(value.encode_utf16().count())))]),
            obj(vec![("kind", s("target_extension")), ("evidence_kind", s("derived")), ("extension", target_extension.map_or(Null, s))]),
            obj(vec![("kind", s("show_command_minimized")), ("evidence_kind", s("derived")), ("value", Bool(shortcut_field(report, "header").and_then(|header| shortcut_field(header, "show_command")).and_then(|show| shortcut_field(show, "raw")).and_then(|value| match value { Num(raw) => raw.parse::<u32>().ok(), _ => None }) == Some(7)))]),
            obj(vec![("kind", s("icon_location_differs_from_target")), ("evidence_kind", s("derived")), ("value", if path_unknown && icon_difference == Some(true) { Null } else { icon_difference.map_or(Null, Bool) })]),
        ])),
    ])
}

fn shortcut_normalized_result(
    bytes: &[u8],
    path: &str,
    sha256: &str,
    length: u64,
    max_id_list_items: usize,
    max_extra_data_blocks: usize,
    max_string_bytes: usize,
) -> Result<(Json, Vec<Json>, Vec<String>)> {
    let header = shortcut_header(bytes)?;
    let flags = shortcut_field(&header, "link_flags")
        .and_then(|value| shortcut_field(value, "raw"))
        .and_then(|value| match value { Num(raw) => raw.parse::<u32>().ok(), _ => None })
        .ok_or("Shortcut link flags are unavailable")?;
    let mut walk = ShortcutWalk {
        offset: 76,
        issues: Vec::new(),
        failing_offset: None,
        stopped: false,
        string_bytes: 0,
        max_string_bytes,
        uncertain_local: false,
        uncertain_network: false,
        uncertain_suffix: false,
        uncertain_environment: false,
    };
    let id_list = if flags & 1 != 0 { shortcut_parse_id_list(bytes, &mut walk, max_id_list_items)? } else { None };
    let link_info = if flags & 2 != 0 && !walk.stopped { shortcut_parse_link_info(bytes, &mut walk)? } else { None };
    let string_data = shortcut_parse_string_data(bytes, &mut walk, flags)?;
    let extra_data = if !walk.stopped {
        shortcut_parse_extra_data(bytes, &mut walk, max_extra_data_blocks)?
    } else {
        obj(vec![("blocks", Arr(Vec::new())), ("terminal_offset", Null)])
    };
    let terminal_offset = shortcut_field(&extra_data, "terminal_offset").and_then(|value| match value { Num(raw) => raw.parse::<usize>().ok(), _ => None });
    if terminal_offset.is_some() && walk.offset < bytes.len() {
        let offset = walk.offset;
        let trailing = bytes.len() - offset;
        shortcut_note(&mut walk, "malformed_structure", offset, format!("{trailing} byte(s) follow the ExtraData TerminalBlock and are not part of the Shell Link"), false);
    }
    let mut signatures = Vec::new();
    if let Some(Arr(blocks)) = shortcut_field(&extra_data, "blocks") {
        signatures.extend(blocks.iter().filter_map(|block| shortcut_field(block, "signature").and_then(|value| match value { Num(raw) => raw.parse::<u32>().ok(), _ => None })));
    }
    let expected_blocks = [
        (0x0000_0200u32, 0xa000_0001u32, "HasExpString", "EnvironmentVariableDataBlock"),
        (0x0000_1000, 0xa000_0006, "HasDarwinID", "DarwinDataBlock"),
        (0x0000_4000, 0xa000_0007, "HasExpIcon", "IconEnvironmentDataBlock"),
        (0x0002_0000, 0xa000_0008, "RunWithShimLayer", "ShimDataBlock"),
    ];
    let unseen = expected_blocks.iter().filter(|(bit, signature, _, _)| flags & bit != 0 && !signatures.contains(signature)).collect::<Vec<_>>();
    if terminal_offset.is_some() {
        for (_, _, flag_name, block_name) in unseen {
            let offset = terminal_offset.unwrap_or(walk.offset);
            shortcut_note(&mut walk, "missing_extra_data_block", offset, format!("{flag_name} is set and {block_name} is absent"), false);
        }
    } else if !unseen.is_empty() && walk.issues.is_empty() {
        let offset = walk.offset;
        shortcut_note(&mut walk, "truncated", offset, "ExtraData TerminalBlock is absent", false);
    }
    let report_base = obj(vec![
        ("artifact", obj(vec![("path", s(path)), ("sha256", s(sha256)), ("bytes", Num(length.to_string()))])),
        ("header", header),
        ("id_list", id_list.map_or(Null, |value| value)),
        ("link_info", link_info.map_or(Null, |value| value)),
        ("string_data", string_data),
        ("extra_data", extra_data.clone()),
    ]);
    let observations = shortcut_observations(&report_base, flags, &walk);
    let partial = !walk.issues.is_empty();
    let coverage = obj(vec![
        ("status", s(if partial { "partial" } else { "complete" })),
        ("reason", if partial { s(&format!("{} Shell Link issue(s) affect reported rows; see issues", walk.issues.len())) } else { Null }),
        ("examined_id_list_items", shortcut_num(shortcut_field(&report_base, "id_list").and_then(|value| shortcut_field(value, "item_count")).and_then(|value| match value { Num(raw) => raw.parse::<usize>().ok(), _ => None }).unwrap_or(0))),
        ("examined_extra_data_blocks", shortcut_num(shortcut_field(&extra_data, "blocks").and_then(|value| match value { Arr(items) => Some(items.len()), _ => None }).unwrap_or(0))),
        ("failing_offset", walk.failing_offset.map_or(Null, shortcut_num)),
    ]);
    let limitations = vec![
        "Rows reproduce the selected Shell Link bytes; they do not resolve, open, or execute the link target.".to_owned(),
        "ANSI strings use a byte-preserving Latin1 projection. The original system ANSI code page is unobserved.".to_owned(),
        "Volume serial, NetBIOS machine id, and Tracker droid values are recorded as stored. Host identity is not verified.".to_owned(),
    ];
    let normalized = match report_base {
        Obj(mut fields) => {
            fields.insert("observations".into(), shortcut_field(&observations, "observations").cloned().unwrap_or(Arr(Vec::new())));
            fields.insert("coverage".into(), coverage);
            fields.insert("issues".into(), Arr(walk.issues));
            fields.insert("limitations".into(), Arr(limitations.iter().map(|value| s(value)).collect()));
            Obj(fields)
        }
        _ => unreachable!(),
    };
    let mut locations = vec![obj(vec![("kind", s("artifact-path")), ("path", s(path))])];
    locations.push(obj(vec![("kind", s("file-offset-range")), ("start", Num("0".into())), ("end", Num("76".into()))]));
    if let Some(location) = shortcut_field(&normalized, "id_list").and_then(|value| shortcut_field(value, "location")) {
        let start = shortcut_field(location, "offset").cloned().unwrap_or(Num("0".into()));
        let end = match (start.clone(), shortcut_field(location, "bytes").cloned().unwrap_or(Num("0".into()))) {
            (Num(start), Num(bytes)) => Num(start.parse::<usize>().unwrap_or(0).saturating_add(bytes.parse::<usize>().unwrap_or(0)).to_string()),
            _ => Num("0".into()),
        };
        locations.push(obj(vec![("kind", s("file-offset-range")), ("start", start), ("end", end)]));
    }
    if let Some(location) = shortcut_field(&normalized, "link_info").and_then(|value| shortcut_field(value, "location")) {
        let start = shortcut_field(location, "offset").cloned().unwrap_or(Num("0".into()));
        let end = match (start.clone(), shortcut_field(location, "bytes").cloned().unwrap_or(Num("0".into()))) {
            (Num(start), Num(bytes)) => Num(start.parse::<usize>().unwrap_or(0).saturating_add(bytes.parse::<usize>().unwrap_or(0)).to_string()),
            _ => Num("0".into()),
        };
        locations.push(obj(vec![("kind", s("file-offset-range")), ("start", start), ("end", end)]));
    }
    Ok((normalized, locations, limitations))
}

fn shortcut_linked_ancestor(path: &Path) -> Option<std::path::PathBuf> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().ok()?.join(path)
    };
    for current in shortcut_ancestor_paths(&absolute) {
        let metadata = match std::fs::symlink_metadata(&current) {
            Ok(metadata) => metadata,
            Err(_) => return None,
        };
        #[cfg(windows)]
        let linked = {
            use std::os::windows::fs::MetadataExt;
            metadata.file_attributes() & 0x0000_0400 != 0
                && matches!(
                    shortcut_windows_reparse_tag(&current),
                    Some(0xa000_0003 | 0xa000_000c)
                )
        };
        #[cfg(not(windows))]
        let linked = metadata.file_type().is_symlink();
        if linked {
            return Some(current);
        }
    }
    None
}

#[cfg(windows)]
fn shortcut_ancestor_paths(path: &Path) -> Vec<std::path::PathBuf> {
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    let units: Vec<u16> = path.as_os_str().encode_wide().collect();
    let separator = |unit: u16| unit == b'\\' as u16 || unit == b'/' as u16;
    let mut root_end = 0usize;
    if units.len() >= 4
        && separator(units[0])
        && separator(units[1])
        && matches!(units[2], 0x3f | 0x2e)
        && separator(units[3])
    {
        root_end = 4;
    }
    if units.get(root_end + 1) == Some(&(b':' as u16))
        && units.get(root_end).is_some_and(|unit| *unit <= 0x7f && (*unit as u8).is_ascii_alphabetic())
    {
        root_end += 2;
    }
    while units.get(root_end).is_some_and(|unit| separator(*unit)) {
        root_end += 1;
    }
    let root = &units[..root_end];
    let absolute = root.last().is_some_and(|unit| separator(*unit));
    let literal = root.len() >= 4
        && separator(root[0])
        && separator(root[1])
        && root[2] == b'?' as u16
        && separator(root[3]);
    let mut kept: Vec<(Vec<u16>, Vec<u16>)> = Vec::new();
    let mut cursor = root_end;
    while cursor < units.len() {
        let name_start = cursor;
        while cursor < units.len() && !separator(units[cursor]) {
            cursor += 1;
        }
        let name = units[name_start..cursor].to_vec();
        let separators_start = cursor;
        while cursor < units.len() && separator(units[cursor]) {
            cursor += 1;
        }
        let spelled = units[name_start..cursor].to_vec();
        if !literal && name == [b'.' as u16] {
            continue;
        }
        if !literal && name == [b'.' as u16, b'.' as u16] {
            if kept.last().is_some_and(|(last, _)| last != &[b'.' as u16, b'.' as u16]) {
                kept.pop();
                continue;
            }
            if absolute {
                continue;
            }
        }
        let _ = separators_start;
        kept.push((name, spelled));
    }
    let ancestors = kept.len().saturating_sub(1);
    let mut prefix = root.to_vec();
    let mut paths = Vec::with_capacity(ancestors);
    for (name, spelled) in kept.into_iter().take(ancestors) {
        let mut current = prefix.clone();
        current.extend_from_slice(&name);
        paths.push(std::path::PathBuf::from(std::ffi::OsString::from_wide(&current)));
        prefix.extend_from_slice(&spelled);
    }
    paths
}

#[cfg(not(windows))]
fn shortcut_ancestor_paths(path: &Path) -> Vec<std::path::PathBuf> {
    use std::path::Component;
    let components: Vec<_> = path.components().collect();
    let mut normalized = Vec::with_capacity(components.len());
    for component in components {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(normalized.last(), Some(Component::Normal(_))) {
                    normalized.pop();
                } else if !path.is_absolute() {
                    normalized.push(component);
                }
            }
            _ => normalized.push(component),
        }
    }
    let mut current = std::path::PathBuf::new();
    let mut paths = Vec::with_capacity(normalized.len().saturating_sub(1));
    for component in normalized.iter().take(normalized.len().saturating_sub(1)) {
        current.push(component.as_os_str());
        paths.push(current.clone());
    }
    paths
}

#[cfg(windows)]
fn shortcut_windows_reparse_tag(path: &Path) -> Option<u32> {
    #[repr(C)]
    struct FindDataW {
        attributes: u32,
        creation_time: [u32; 2],
        last_access_time: [u32; 2],
        last_write_time: [u32; 2],
        file_size_high: u32,
        file_size_low: u32,
        reparse_tag: u32,
        reserved: u32,
        file_name: [u16; 260],
        alternate_file_name: [u16; 14],
    }
    use std::os::windows::ffi::OsStrExt;
    unsafe extern "system" {
        #[link_name = "FindFirstFileW"]
        fn find_first_file_w(path: *const u16, data: *mut FindDataW) -> *mut std::ffi::c_void;
        #[link_name = "FindClose"]
        fn find_close(search: *mut std::ffi::c_void) -> i32;
    }
    let mut name: Vec<u16> = path.as_os_str().encode_wide().collect();
    name.push(0);
    let mut data = std::mem::MaybeUninit::<FindDataW>::uninit();
    let search = unsafe { find_first_file_w(name.as_ptr(), data.as_mut_ptr()) };
    if search as isize == -1 {
        return None;
    }
    let data = unsafe { data.assume_init() };
    unsafe {
        let _ = find_close(search);
    }
    Some(data.reparse_tag)
}

fn shortcut_linked_ancestor_error(ancestor: &Path) -> String {
    let operation = "inspect_windows_shortcut";
    let linked = ancestor.to_string_lossy();
    let message = format!(
        "Selected shortcut path passes through a directory link or junction, which this offline operation does not follow: {linked}. Select the shortcut by a path without links."
    );
    let remediation = format!(
        "Read the declared input schema or CLI usage for {operation}; if using MCP and the catalog may be stale, call tools/list. Correct the listed fields, then retry. Do not repeat the unchanged call."
    );
    obj(vec![("error", obj(vec![
        ("code", s("invalid_request")),
        ("category", s("invalid_input")),
        ("message", s("Analysis input is invalid. Check the arguments and try again.")),
        ("retryable", Bool(false)),
        ("remediation", obj(vec![("action", s(&remediation))])),
        ("recovery", obj(vec![
            ("kind", s("inspect_input_contract")),
            ("operation", s(operation)),
        ])),
        ("details", obj(vec![
            ("operation", s(operation)),
            ("issues", Arr(vec![obj(vec![
                ("path", Arr(vec![s("path")])),
                ("reason", s("invalid_value")),
                ("message", s(&message)),
                ("observed", obj(vec![("linked_ancestor", s(&linked))])),
            ])])),
        ])),
    ]))]).string()
}

fn import_report(args: &Json) -> Result<String> {
    let (examined, report) = pe_import_report(args)?;
    let _ = examined;
    Ok(report)
}

fn export_report(args: &Json) -> Result<String> {
    native_exports(args)
}

fn file_hash(path: &std::path::Path) -> Result<(u64, String)> {
    let (mut file, len) = open_file(path)?;
    let mut hasher = super::incremental_digest::Digest::new();
    let mut buffer = [0u8; 65536];
    loop {
        let n = file.read(&mut buffer).map_err(|e| format!("Cannot read the named file: {e}"))?;
        if n == 0 {
            break;
        }
        hasher.update(&buffer[..n]).map_err(|e| e.to_string())?;
    }
    Ok((len, hasher.finish()))
}

/// Both files inside this budget are compared byte-exactly by the record
/// model; beyond it the comparison stays a streaming digest comparison.
const EXACT_COMPARE_BUDGET: u64 = 64 * 1024 * 1024;

fn file_compare(args: &Json) -> Result<String> {
    let left = path_arg(args)?;
    let other = text(args, "other");
    if other.is_empty() || other.contains('\0') {
        return Err("Name the other file with other.".into());
    }
    let right = std::path::PathBuf::from(other);
    // Inside the budget the record model compares the exact bytes; past it
    // the streaming path compares digests. Both answer in the same shape.
    let (_, left_len) = open_file(&left)?;
    let (_, right_len) = open_file(&right)?;
    if left_len <= EXACT_COMPARE_BUDGET && right_len <= EXACT_COMPARE_BUDGET {
        let (_, _, left_bytes) = read_limited(&left, left_len, None)?;
        let (_, _, right_bytes) = read_limited(&right, right_len, None)?;
        return Ok(super::format_records::compare_bytes(&left_bytes, &right_bytes));
    }
    let (left_len, left_hash) = file_hash(&left)?;
    let (right_len, right_hash) = file_hash(&right)?;
    Ok(format!(
        "left {left_len} bytes SHA-256 {left_hash}\nright {right_len} bytes SHA-256 {right_hash}\n{}",
        if left_hash == right_hash { "bytes match" } else { "bytes differ" }
    ))
}

fn python_header(args: &Json) -> Result<String> {
    use crate::evidence_bundle::admission;
    let path_text = text(args, "path");
    let prefix = held_prefix(args)?;
    match super::declared_records::code_header(&prefix) {
        Some(report) => Ok(report),
        None => Err(admission::analysis_input(
            "inspect_python_pyc",
            vec![admission::issue(
                admission::text_path(&["path"]),
                "invalid_format",
                Some(&format!("Selected artifact {path_text}: Pyc magic is not a little-endian integer followed by CR LF.")),
                None,
                None,
            )],
            admission::file_snapshot(&path_text),
        )),
    }
}

fn debug_link_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    // The advertised schema carries candidate_path and max_entries; both
    // reach the record model so a caller-selected file is verified by the
    // debuglink CRC-32 instead of being ignored.
    let candidate = optional_text(args, "candidate_path")?;
    let max_entries = bounded_u64(args, "max_entries", super::format_records::RECORD_BUDGET as u64, 1, 256)?;
    let text = if candidate.is_none() && max_entries == super::format_records::RECORD_BUDGET as u64 {
        super::format_records::debug_link(&prefix)
    } else {
        super::format_records::debug_link_with(&prefix, candidate.as_deref(), max_entries as usize)
    };
    text.ok_or_else(|| "Not an ELF image.".into())
}

fn dependency_report(args: &Json) -> Result<String> {
    let prefix = held_inspection_bytes(args, 64 * 1024 * 1024)?;
    let mut report = super::format_records::elf_dependencies(&prefix).ok_or_else(|| "Not an ELF image.".to_string())?;
    if let Some(details) = elf_dependency_details(&prefix) {
        report.push('\n');
        report.push_str(&details);
    }
    Ok(report)
}

const ELF_SYMBOL_BUDGET: usize = 262_144;

#[derive(Clone, Copy)]
struct ElfLoadRange {
    offset: u64,
    address: u64,
    file_size: u64,
}

struct ElfDynamicMetadata {
    class: u8,
    loads: Vec<ElfLoadRange>,
    tags: Vec<(i64, u64)>,
}

struct ElfDynamicSymbol {
    index: usize,
    name: String,
    value: u64,
    binding: u8,
    section_index: u16,
}

fn elf_u16(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(bytes.get(at..at.checked_add(2)?)?.try_into().ok()?))
}

fn elf_u32(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(at..at.checked_add(4)?)?.try_into().ok()?))
}

fn elf_u64(bytes: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(bytes.get(at..at.checked_add(8)?)?.try_into().ok()?))
}

fn elf_dynamic_metadata(bytes: &[u8]) -> Option<ElfDynamicMetadata> {
    if bytes.len() < 64 || bytes.get(..4)? != b"\x7fELF" || bytes[5] != 1 {
        return None;
    }
    let class = bytes[4];
    let (phoff, phentsize, phnum, minimum, dynamic_step) = match class {
        2 => (usize::try_from(elf_u64(bytes, 32)?).ok()?, elf_u16(bytes, 54)? as usize, elf_u16(bytes, 56)? as usize, 56usize, 16usize),
        1 => (elf_u32(bytes, 28)? as usize, elf_u16(bytes, 42)? as usize, elf_u16(bytes, 44)? as usize, 32usize, 8usize),
        _ => return None,
    };
    if phentsize < minimum {
        return None;
    }
    let mut loads = Vec::new();
    let mut dynamic = None;
    for index in 0..phnum {
        let at = phoff.checked_add(index.checked_mul(phentsize)?)?;
        if at.checked_add(phentsize)? > bytes.len() {
            return None;
        }
        let kind = elf_u32(bytes, at)?;
        let (offset, address, file_size) = if class == 2 {
            (elf_u64(bytes, at + 8)?, elf_u64(bytes, at + 16)?, elf_u64(bytes, at + 32)?)
        } else {
            (elf_u32(bytes, at + 4)? as u64, elf_u32(bytes, at + 8)? as u64, elf_u32(bytes, at + 16)? as u64)
        };
        if kind == 1 {
            loads.push(ElfLoadRange { offset, address, file_size });
        } else if kind == 2 {
            dynamic = Some((usize::try_from(offset).ok()?, usize::try_from(file_size).ok()?));
        }
    }
    let (dynamic_at, dynamic_size) = dynamic?;
    let dynamic_table = bytes.get(dynamic_at..dynamic_at.checked_add(dynamic_size)?)?;
    let mut tags = Vec::new();
    for at in (0..dynamic_table.len()).step_by(dynamic_step) {
        if at.checked_add(dynamic_step)? > dynamic_table.len() {
            break;
        }
        let (tag, value) = if class == 2 {
            (i64::from_le_bytes(dynamic_table.get(at..at + 8)?.try_into().ok()?), u64::from_le_bytes(dynamic_table.get(at + 8..at + 16)?.try_into().ok()?))
        } else {
            (i32::from_le_bytes(dynamic_table.get(at..at + 4)?.try_into().ok()?) as i64, elf_u32(dynamic_table, at + 4)? as u64)
        };
        if tag == 0 {
            break;
        }
        tags.push((tag, value));
    }
    Some(ElfDynamicMetadata { class, loads, tags })
}

fn elf_dynamic_tag(metadata: &ElfDynamicMetadata, tag: i64) -> Option<u64> {
    metadata.tags.iter().rev().find(|(candidate, _)| *candidate == tag).map(|(_, value)| *value)
}

fn elf_map_address(loads: &[ElfLoadRange], address: u64) -> Option<usize> {
    loads.iter().find_map(|load| {
        let delta = address.checked_sub(load.address)?;
        if delta >= load.file_size {
            return None;
        }
        usize::try_from(load.offset.checked_add(delta)?).ok()
    })
}

fn elf_string(bytes: &[u8], start: usize, size: usize, offset: u32) -> Option<String> {
    let at = start.checked_add(offset as usize)?;
    let end = start.checked_add(size)?;
    if at >= end {
        return None;
    }
    let slice = bytes.get(at..end)?;
    let terminator = slice.iter().position(|byte| *byte == 0)?;
    Some(String::from_utf8_lossy(&slice[..terminator]).into_owned())
}

fn elf_dynamic_symbols(bytes: &[u8]) -> Option<(Vec<ElfDynamicSymbol>, bool)> {
    if bytes.len() < 64 || bytes.get(..4)? != b"\x7fELF" || bytes[5] != 1 {
        return None;
    }
    let class = bytes[4];
    let (shoff, shentsize, shnum, minimum_header, minimum_symbol) = match class {
        2 => (usize::try_from(elf_u64(bytes, 40)?).ok()?, elf_u16(bytes, 58)? as usize, elf_u16(bytes, 60)? as usize, 64usize, 24usize),
        1 => (elf_u32(bytes, 32)? as usize, elf_u16(bytes, 46)? as usize, elf_u16(bytes, 48)? as usize, 40usize, 16usize),
        _ => return None,
    };
    if shentsize < minimum_header || shnum == 0 {
        return None;
    }
    let headers_end = shoff.checked_add(shentsize.checked_mul(shnum)?)?;
    if headers_end > bytes.len() {
        return None;
    }
    let mut symbols = Vec::new();
    let mut truncated = false;
    for section_index in 0..shnum {
        let header_at = shoff.checked_add(section_index.checked_mul(shentsize)?)?;
        if elf_u32(bytes, header_at + 4)? != 11 {
            continue;
        }
        let (table_offset, table_size, string_index, entry_size) = if class == 2 {
            (usize::try_from(elf_u64(bytes, header_at + 24)?).ok()?, usize::try_from(elf_u64(bytes, header_at + 32)?).ok()?, elf_u32(bytes, header_at + 40)? as usize, usize::try_from(elf_u64(bytes, header_at + 56)?).ok()?)
        } else {
            (elf_u32(bytes, header_at + 16)? as usize, elf_u32(bytes, header_at + 20)? as usize, elf_u32(bytes, header_at + 24)? as usize, elf_u32(bytes, header_at + 36)? as usize)
        };
        if entry_size < minimum_symbol || string_index >= shnum {
            continue;
        }
        let string_header = shoff.checked_add(string_index.checked_mul(shentsize)?)?;
        let (strings_at, strings_size) = if class == 2 {
            (usize::try_from(elf_u64(bytes, string_header + 24)?).ok()?, usize::try_from(elf_u64(bytes, string_header + 32)?).ok()?)
        } else {
            (elf_u32(bytes, string_header + 16)? as usize, elf_u32(bytes, string_header + 20)? as usize)
        };
        let strings_end = strings_at.checked_add(strings_size)?;
        let table_end = table_offset.checked_add(table_size)?;
        if strings_end > bytes.len() || table_end > bytes.len() {
            return None;
        }
        let count = table_size / entry_size;
        let remaining = ELF_SYMBOL_BUDGET.saturating_sub(symbols.len());
        let take = count.min(remaining);
        truncated |= take < count;
        for index in 0..take {
            let at = table_offset.checked_add(index.checked_mul(entry_size)?)?;
            let name_offset = elf_u32(bytes, at)?;
            if name_offset == 0 {
                continue;
            }
            let (value, binding, section_index) = if class == 2 {
                (elf_u64(bytes, at + 8)?, bytes.get(at + 4).copied()? >> 4, elf_u16(bytes, at + 6)?)
            } else {
                (elf_u32(bytes, at + 4)? as u64, bytes.get(at + 12).copied()? >> 4, elf_u16(bytes, at + 14)?)
            };
            let Some(name) = elf_string(bytes, strings_at, strings_size, name_offset) else {
                continue;
            };
            if !name.is_empty() {
                symbols.push(ElfDynamicSymbol { index, name, value, binding, section_index });
            }
        }
        if truncated {
            break;
        }
    }
    Some((symbols, truncated))
}

fn elf_version_requirements(
    bytes: &[u8],
    metadata: &ElfDynamicMetadata,
    string_table: u64,
) -> (Vec<(u16, String)>, Vec<String>) {
    let mut versions = Vec::new();
    let mut lines = Vec::new();
    let Some(version_table) = elf_dynamic_tag(metadata, 0x6fff_fffe) else {
        return (versions, lines);
    };
    let declared_records = elf_dynamic_tag(metadata, 0x6fff_ffff).unwrap_or(0).min(4096) as usize;
    lines.push(format!("DT_VERNEED records {declared_records}"));
    let Some(mut record_at) = elf_map_address(&metadata.loads, version_table) else {
        lines.push("DT_VERNEED is outside the captured loads".into());
        return (versions, lines);
    };
    for _ in 0..declared_records {
        let Some(record) = bytes.get(record_at..record_at.saturating_add(16)) else {
            lines.push("partial: an ELF version-needed record was not captured".into());
            break;
        };
        let auxiliary_count = u16::from_le_bytes([record[2], record[3]]) as usize;
        let library_offset = u32::from_le_bytes(record[4..8].try_into().ok().unwrap_or([0; 4]));
        let auxiliary_delta = u32::from_le_bytes(record[8..12].try_into().ok().unwrap_or([0; 4])) as usize;
        let next_delta = u32::from_le_bytes(record[12..16].try_into().ok().unwrap_or([0; 4])) as usize;
        let Some(strings_at) = elf_map_address(&metadata.loads, string_table) else {
            lines.push("DT_STRTAB is outside the captured loads".into());
            break;
        };
        let library = elf_string(bytes, strings_at, bytes.len().saturating_sub(strings_at), library_offset)
            .unwrap_or_else(|| "library name unavailable".into());
        if auxiliary_delta != 0 {
            let Some(mut auxiliary_at) = record_at.checked_add(auxiliary_delta) else {
                lines.push("partial: an ELF version-auxiliary offset overflowed".into());
                break;
            };
            for _ in 0..auxiliary_count.min(4096) {
                let Some(auxiliary) = bytes.get(auxiliary_at..auxiliary_at.saturating_add(16)) else {
                    lines.push("partial: an ELF version auxiliary was not captured".into());
                    break;
                };
                let hash = u32::from_le_bytes(auxiliary[0..4].try_into().ok().unwrap_or([0; 4]));
                let flags = u16::from_le_bytes([auxiliary[4], auxiliary[5]]);
                let index = u16::from_le_bytes([auxiliary[6], auxiliary[7]]) & 0x7fff;
                let name_offset = u32::from_le_bytes(auxiliary[8..12].try_into().ok().unwrap_or([0; 4]));
                let version_name = elf_string(bytes, strings_at, bytes.len().saturating_sub(strings_at), name_offset)
                    .unwrap_or_else(|| "version name unavailable".into());
                versions.push((index, version_name.clone()));
                lines.push(format!("version requirement {library} {version_name} index {index} hash {hash:#x} flags {flags:#x}"));
                let aux_next = u32::from_le_bytes(auxiliary[12..16].try_into().ok().unwrap_or([0; 4])) as usize;
                if aux_next == 0 {
                    break;
                }
                let Some(next) = auxiliary_at.checked_add(aux_next) else {
                    lines.push("partial: an ELF version-auxiliary chain overflowed".into());
                    break;
                };
                auxiliary_at = next;
            }
        }
        if next_delta == 0 {
            break;
        }
        let Some(next) = record_at.checked_add(next_delta) else {
            lines.push("partial: an ELF version-needed chain overflowed".into());
            break;
        };
        record_at = next;
    }
    (versions, lines)
}

fn elf_dependency_details(bytes: &[u8]) -> Option<String> {
    let metadata = elf_dynamic_metadata(bytes)?;
    let (symbols, truncated) = elf_dynamic_symbols(bytes)?;
    let imports = symbols.iter().filter(|symbol| symbol.section_index == 0).collect::<Vec<_>>();
    let string_table = elf_dynamic_tag(&metadata, 5);
    let (versions, mut lines) = string_table.map_or_else(|| (Vec::new(), Vec::new()), |table| elf_version_requirements(bytes, &metadata, table));
    if let Some(versym) = elf_dynamic_tag(&metadata, 0x6fff_fff0) {
        let entry_count = symbols.iter().map(|symbol| symbol.index.saturating_add(1)).max().unwrap_or(0);
        lines.push(format!("DT_VERSYM table {versym:#x} entries at least {entry_count}"));
    }
    lines.push(format!("undefined dynamic symbol imports {}", imports.len()));
    for symbol in imports {
        let version = elf_dynamic_tag(&metadata, 0x6fff_fff0)
            .and_then(|table| elf_map_address(&metadata.loads, table))
            .and_then(|at| at.checked_add(symbol.index.checked_mul(2)?))
            .and_then(|at| elf_u16(bytes, at))
            .map(|value| value & 0x7fff)
            .and_then(|index| versions.iter().find(|(version_index, _)| *version_index == index).map(|(_, name)| name.as_str()));
        if let Some(version) = version {
            lines.push(format!("dynamic import {}@{version}", symbol.name));
        } else {
            lines.push(format!("dynamic import {}", symbol.name));
        }
    }
    if truncated {
        lines.push(format!("partial: dynamic symbol budget {ELF_SYMBOL_BUDGET} was exhausted"));
    }
    Some(lines.join("\n"))
}

fn resource_report(args: &Json) -> Result<String> {
    let max_entries = optional_u64(args, "max_entries")?.unwrap_or(16).clamp(1, 65_536) as usize;
    let prefix = held_prefix(args)?;
    super::format_records::resources(&prefix, max_entries).ok_or_else(|| "Not a PE image.".into())
}

fn load_config_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::load_config(&prefix).ok_or_else(|| "Not a PE image.".into())
}

fn beam_report(args: &Json) -> Result<String> {
    let max_file = bounded_u64(args, "max_file_bytes", 16 * 1024 * 1024, 16, 536_870_912)?;
    let max_chunks = bounded_u64(args, "max_chunks", 256, 1, 256)? as usize;
    let max_atoms = bounded_u64(args, "max_atoms", 65_536, 1, 65_536)? as usize;
    let detail = match optional_text(args, "detail")?.unwrap_or("complete") {
        "complete" => true,
        "summary" => false,
        other => return Err(format!("detail {other} is not complete or summary")),
    };
    let view = beam_view(args)?;
    let path = path_arg(args)?;
    let (len, digest, bytes) = read_captured(&path, max_file, None, true, None)?;
    if bytes.len() as u64 != len {
        return Err(format!("BEAM file is {len} bytes, longer than max_file_bytes {max_file}. The container was not returned."));
    }
    let mut report = match beam_from(&bytes, max_chunks, max_atoms, detail, view.as_ref()) {
        Ok(report) => report,
        Err(error) => match super::format_records::beam_chunks(&bytes) {
            // The deep reader stopped, but the record model still lists the
            // container's chunks. A non-BEAM file has no chunks to list, so
            // its original error is returned unchanged.
            Some(shallow) => format!("{shallow}\nThe deep BEAM reader stopped: {error}."),
            None => return Err(error),
        },
    };
    report.push_str(&format!("\nSHA-256 {digest}."));
    Ok(report)
}

fn dwarf_report(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let max_file = bounded_u64(args, "max_file_bytes", OVERVIEW_PREFIX as u64, 64, 536_870_912)?;
    let offset = bounded_u64(args, "offset", 0, 0, 100_000)?;
    let limit = bounded_u64(args, "limit", 64, 1, 256)?;
    let architecture = optional_text(args, "architecture")?;
    let (len, digest, bytes) = read_captured(&path, max_file, None, true, None)?;
    let mut text = dwarf_units(&bytes, offset, limit, architecture, max_file as usize)?;
    text.push_str(&format!("max_file_bytes {max_file}. examined {} of {len}. SHA-256 {digest}.\n", bytes.len()));
    if bytes.len() as u64 != len {
        text.push_str("coverage partial. The image is longer than the examined prefix, so a declared debug section past that prefix was not read.\n");
        mark_coverage_partial("The image is longer than the examined prefix.");
    }
    Ok(text)
}

fn symbol_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::elf_symbols(&prefix).ok_or_else(|| "Not an ELF image.".into())
}

fn pdb_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::pe_debug(&prefix).ok_or_else(|| "Not a PE image.".into())
}

fn line_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::line_header(&prefix).ok_or_else(|| "Not an ELF image.".into())
}

fn mach_symbol_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::image_mach::symbol_text(&prefix).ok_or_else(|| "Not a Mach-O image.".into())
}

fn relocation_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::elf_relocations(&prefix).ok_or_else(|| "Not an ELF image.".into())
}

fn exception_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::pe_exceptions(&prefix).ok_or_else(|| "Not a PE image.".into())
}

fn unwind_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::eh_frame(&prefix).ok_or_else(|| "Not an ELF image.".into())
}

fn init_array_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::init_arrays(&prefix).ok_or_else(|| "Not an ELF image.".into())
}

fn function_start_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::image_mach::function_start_text(&prefix).ok_or_else(|| "No Mach-O function-start command was captured.".into())
}

fn data_in_code_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::image_mach::data_in_code_text(&prefix).ok_or_else(|| "No Mach-O data-in-code command was captured.".into())
}

fn dyld_info_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::image_mach::dyld_info_text(&prefix).ok_or_else(|| "No Mach-O dynamic-linker command was captured.".into())
}

fn tls_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::tls(&prefix).ok_or_else(|| "Not a PE image.".into())
}

fn dynamic_symbol_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::image_mach::dysymtab_text(&prefix).ok_or_else(|| "No Mach-O dynamic symbol table command was captured.".into())
}

fn encryption_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::image_mach::encryption_text(&prefix).ok_or_else(|| "No Mach-O encryption command was captured.".into())
}

fn source_version_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::image_mach::source_version_text(&prefix).ok_or_else(|| "No Mach-O source-version command was captured.".into())
}

fn code_signature_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::image_mach::code_signature_text(&prefix).ok_or_else(|| "No Mach-O code-signature command was captured.".into())
}

fn linker_option_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::image_mach::linker_option_text(&prefix).ok_or_else(|| "No Mach-O linker-option command was captured.".into())
}

fn version_min_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::image_mach::version_min_text(&prefix).ok_or_else(|| "No Mach-O minimum-version command was captured.".into())
}

fn indirect_symbol_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::image_mach::indirect_symbol_text(&prefix).ok_or_else(|| "No Mach-O indirect symbol table was captured.".into())
}

fn bound_import_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::bound_imports(&prefix).ok_or_else(|| "Not a PE image.".into())
}

fn twolevel_hint_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::image_mach::twolevel_hint_text(&prefix).ok_or_else(|| "No Mach-O two-level hint command was captured.".into())
}

fn routine_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::image_mach::routines_text(&prefix).ok_or_else(|| "No Mach-O routine command was captured.".into())
}

fn comment_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::comment_text(&prefix).ok_or_else(|| "Not an ELF image.".into())
}

fn interpreter_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::interpreter_text(&prefix).ok_or_else(|| "Not an ELF image.".into())
}

fn rich_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::rich_text(&prefix).ok_or_else(|| "Not a PE image.".into())
}

fn frame_header_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::frame_header_text(&prefix).ok_or_else(|| "Not an ELF image.".into())
}

fn coff_symbol_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::coff_symbol_text(&prefix).ok_or_else(|| "Not a PE image.".into())
}

fn dylib_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::image_mach::dylib_text(&prefix).ok_or_else(|| "No Mach-O library command was captured.".into())
}

fn clr_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::clr_text(&prefix).ok_or_else(|| "Not a PE image.".into())
}

fn checksum_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::checksum_text(&prefix).ok_or_else(|| "Not a PE image.".into())
}

fn elf_abi_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::elf_abi_text(&prefix).ok_or_else(|| "Not an ELF image.".into())
}

fn subsystem_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::subsystem_text(&prefix).ok_or_else(|| "Not a PE image.".into())
}

fn elf_machine_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::elf_machine_text(&prefix).ok_or_else(|| "Not an ELF image.".into())
}

fn rela_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::rela_text(&prefix).ok_or_else(|| "Not an ELF image.".into())
}

fn gnu_stack_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::gnu_stack_text(&prefix).ok_or_else(|| "Not an ELF image.".into())
}

fn coff_time_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::coff_time_text(&prefix).ok_or_else(|| "Not a PE image.".into())
}

fn flags_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::flags_text(&prefix).ok_or_else(|| "Not an ELF image.".into())
}

fn build_id_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::build_id_text(&prefix).ok_or_else(|| "Not an ELF image.".into())
}

fn image_base_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::image_base_text(&prefix).ok_or_else(|| "Not a PE image.".into())
}

fn file_flags_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::file_chars_text(&prefix).ok_or_else(|| "Not a PE image.".into())
}

fn section_count_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::section_count_text(&prefix).ok_or_else(|| "Not an ELF image.".into())
}

fn slice_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::image_mach::fat_slice_text(&prefix).ok_or_else(|| "No Mach-O or universal image was captured.".into())
}

fn export_base_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::export_base_text(&prefix).ok_or_else(|| "Not a PE image.".into())
}

fn dll_flags_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::dll_chars_text(&prefix).ok_or_else(|| "Not a PE image.".into())
}

fn header_flags_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::image_mach::header_flags_text(&prefix).ok_or_else(|| "No Mach-O image was captured.".into())
}

fn program_count_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::program_count_text(&prefix).ok_or_else(|| "Not an ELF image.".into())
}

fn pe_section_count_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::pe_section_count_text(&prefix).ok_or_else(|| "Not a PE image.".into())
}

fn optional_magic_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::optional_magic_text(&prefix).ok_or_else(|| "Not a PE image.".into())
}

fn elf_class_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::elf_class_text(&prefix).ok_or_else(|| "Not an ELF image.".into())
}

fn image_size_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::image_size_text(&prefix).ok_or_else(|| "Not a PE image.".into())
}

fn file_type_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::image_mach::file_type_text(&prefix).ok_or_else(|| "No Mach-O image was captured.".into())
}

fn linker_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::linker_text(&prefix).ok_or_else(|| "Not a PE image.".into())
}

fn elf_flags_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::elf_flag_text(&prefix).ok_or_else(|| "Not an ELF image.".into())
}

fn cpu_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::image_mach::cpu_text(&prefix).ok_or_else(|| "No Mach-O image was captured.".into())
}

fn alignment_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::alignment_text(&prefix).ok_or_else(|| "Not a PE image.".into())
}

fn header_size_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::header_size_text(&prefix).ok_or_else(|| "Not a PE image.".into())
}

fn version_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::version_text(&prefix).ok_or_else(|| "Not an ELF image.".into())
}

fn command_count_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::image_mach::command_count_text(&prefix).ok_or_else(|| "No Mach-O image was captured.".into())
}

fn stack_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::stack_text(&prefix).ok_or_else(|| "Not a PE image.".into())
}

fn heap_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::heap_text(&prefix).ok_or_else(|| "Not a PE image.".into())
}

fn entry_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::entry_text(&prefix).ok_or_else(|| "Not a PE image.".into())
}

fn elf_size_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::elf_size_text(&prefix).ok_or_else(|| "Not an ELF image.".into())
}

fn directory_count_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::directory_count_text(&prefix).ok_or_else(|| "Not a PE image.".into())
}

fn os_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::os_text(&prefix).ok_or_else(|| "Not a PE image.".into())
}

fn image_version_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::image_version_text(&prefix).ok_or_else(|| "Not a PE image.".into())
}

fn subsystem_version_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::sub_version_text(&prefix).ok_or_else(|| "Not a PE image.".into())
}

fn subtype_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::image_mach::subtype_text(&prefix).ok_or_else(|| "No Mach-O image was captured.".into())
}

fn code_base_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::code_base_text(&prefix).ok_or_else(|| "Not a PE image.".into())
}

fn code_size_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::code_size_text(&prefix).ok_or_else(|| "Not a PE image.".into())
}

fn loader_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::loader_text(&prefix).ok_or_else(|| "Not a PE image.".into())
}

fn reserved_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::image_mach::reserved_text(&prefix).ok_or_else(|| "No Mach-O image was captured.".into())
}

fn initialized_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::initialized_text(&prefix).ok_or_else(|| "Not a PE image.".into())
}

fn uninitialized_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::uninitialized_text(&prefix).ok_or_else(|| "Not a PE image.".into())
}

fn elf_offset_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::elf_offset_text(&prefix).ok_or_else(|| "Not an ELF image.".into())
}

fn win32_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::win32_text(&prefix).ok_or_else(|| "Not a PE image.".into())
}

fn coff_machine_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::machine_text(&prefix).ok_or_else(|| "Not a PE image.".into())
}

fn base_data_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::base_data_text(&prefix).ok_or_else(|| "Not a PE image.".into())
}

fn dos_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::dos_text(&prefix).ok_or_else(|| "Not a PE image.".into())
}

fn magic_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::image_mach::magic_text(&prefix).ok_or_else(|| "No Mach-O image was captured.".into())
}

fn section_name_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::section_name_text(&prefix).ok_or_else(|| "Not a PE image.".into())
}

fn program_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::first_program_text(&prefix).ok_or_else(|| "Not an ELF image.".into())
}

fn section_flag_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::section_flag_text(&prefix).ok_or_else(|| "Not a PE image.".into())
}

fn export_dir_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::export_dir_text(&prefix).ok_or_else(|| "Not a PE image.".into())
}

fn section_span_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::section_span_text(&prefix).ok_or_else(|| "Not a PE image.".into())
}

fn elf_section_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::elf_section_text(&prefix).ok_or_else(|| "Not an ELF image.".into())
}

fn import_dir_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::import_dir_text(&prefix).ok_or_else(|| "Not a PE image.".into())
}

fn reloc_dir_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::reloc_dir_text(&prefix).ok_or_else(|| "Not a PE image.".into())
}

fn resource_dir_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::resource_dir_text(&prefix).ok_or_else(|| "Not a PE image.".into())
}

fn exception_dir_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::exception_dir_text(&prefix).ok_or_else(|| "Not a PE image.".into())
}

fn security_dir_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::security_dir_text(&prefix).ok_or_else(|| "Not a PE image.".into())
}

fn elf_section_span_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::elf_section_address_text(&prefix).ok_or_else(|| "Not an ELF image.".into())
}

fn iat_dir_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::iat_dir_text(&prefix).ok_or_else(|| "Not a PE image.".into())
}

fn delay_dir_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::delay_dir_text(&prefix).ok_or_else(|| "Not a PE image.".into())
}

fn tls_dir_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::tls_dir_text(&prefix).ok_or_else(|| "Not a PE image.".into())
}

fn elf_program_span_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::elf_program_address_text(&prefix).ok_or_else(|| "Not an ELF image.".into())
}

fn arch_dir_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::arch_dir_text(&prefix).ok_or_else(|| "Not a PE image.".into())
}

fn gp_dir_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::gp_dir_text(&prefix).ok_or_else(|| "Not a PE image.".into())
}

fn config_dir_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::config_dir_text(&prefix).ok_or_else(|| "Not a PE image.".into())
}

fn bound_dir_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::bound_dir_text(&prefix).ok_or_else(|| "Not a PE image.".into())
}

fn program_flag_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::elf_program_flag_text(&prefix).ok_or_else(|| "Not an ELF image.".into())
}

fn elf_section_flag_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::elf_section_flag_text(&prefix).ok_or_else(|| "Not an ELF image.".into())
}

fn raw_ptr_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::raw_ptr_text(&prefix).ok_or_else(|| "Not a PE image.".into())
}

fn line_number_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::line_number_text(&prefix).ok_or_else(|| "Not a PE image.".into())
}

fn reloc_ptr_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::reloc_ptr_text(&prefix).ok_or_else(|| "Not a PE image.".into())
}

fn program_align_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::elf_program_align_text(&prefix).ok_or_else(|| "Not an ELF image.".into())
}

fn section_align_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::elf_section_align_text(&prefix).ok_or_else(|| "Not an ELF image.".into())
}

fn section_link_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::elf_section_link_text(&prefix).ok_or_else(|| "Not an ELF image.".into())
}

fn section_offset_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::elf_section_offset_text(&prefix).ok_or_else(|| "Not an ELF image.".into())
}

fn entry_size_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::elf_entry_size_text(&prefix).ok_or_else(|| "Not an ELF image.".into())
}

fn program_mem_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::elf_program_mem_text(&prefix).ok_or_else(|| "Not an ELF image.".into())
}

fn segment_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::image_mach::segment_text(&prefix).ok_or_else(|| "No Mach-O segment command was captured.".into())
}

fn segment_prot_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::image_mach::segment_prot_text(&prefix).ok_or_else(|| "No Mach-O segment command was captured.".into())
}

fn mach_section_count_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::image_mach::mach_section_count_text(&prefix).ok_or_else(|| "No Mach-O segment command was captured.".into())
}

fn phys_addr_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::elf_paddr_text(&prefix).ok_or_else(|| "Not an ELF image.".into())
}

fn section_name_index_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::elf_sh_name_text(&prefix).ok_or_else(|| "Not an ELF image.".into())
}

fn mach_section_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::image_mach::mach_section_text(&prefix).ok_or_else(|| "No Mach-O segment command was captured.".into())
}

fn uuid_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::image_mach::uuid_text(&prefix).ok_or_else(|| "No Mach-O uuid command was captured.".into())
}

fn rpath_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::image_mach::rpath_text(&prefix).ok_or_else(|| "No Mach-O run-path command was captured.".into())
}

fn reloc_block_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::reloc_block_text(&prefix).ok_or_else(|| "Not a PE image.".into())
}

fn main_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::image_mach::main_text(&prefix).ok_or_else(|| "No Mach-O entry command was captured.".into())
}

fn dylinker_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::image_mach::dylinker_text(&prefix).ok_or_else(|| "No Mach-O dynamic-linker command was captured.".into())
}

fn build_version_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::image_mach::build_version_text(&prefix).ok_or_else(|| "No Mach-O build-version command was captured.".into())
}

fn coff_reloc_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::coff_reloc_text(&prefix).ok_or_else(|| "Not a PE image.".into())
}

fn mach_section_align_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::image_mach::mach_section_align_text(&prefix).ok_or_else(|| "No Mach-O segment command was captured.".into())
}

fn mach_section_reloc_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::image_mach::mach_section_reloc_text(&prefix).ok_or_else(|| "No Mach-O segment command was captured.".into())
}

fn fixup_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::image_mach::fixup_text(&prefix).ok_or_else(|| "No Mach-O chained-fixup command was captured.".into())
}

fn export_trie_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::image_mach::export_trie_text(&prefix).ok_or_else(|| "No Mach-O export-trie command was captured.".into())
}

fn reloc_entry_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::reloc_entry_text(&prefix).ok_or_else(|| "Not a PE image.".into())
}

fn mach_reloc_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::image_mach::mach_reloc_text(&prefix).ok_or_else(|| "No Mach-O segment command was captured.".into())
}

fn dynsym_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::elf_sym_info_text(&prefix).ok_or_else(|| "Not an ELF image.".into())
}

fn export_name_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::export_name_text(&prefix).ok_or_else(|| "Not a PE image.".into())
}

fn elf_rel_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::elf_rel_text(&prefix).ok_or_else(|| "Not an ELF image.".into())
}

fn mach_indirect_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::image_mach::mach_indirect_text(&prefix).ok_or_else(|| "No Mach-O segment command was captured.".into())
}

fn thread_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::image_mach::thread_text(&prefix).ok_or_else(|| "No Mach-O thread command was captured.".into())
}

fn import_meta_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::import_meta_text(&prefix).ok_or_else(|| "Not a PE image.".into())
}

fn export_slot_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::export_slot_text(&prefix).ok_or_else(|| "Not a PE image.".into())
}

fn sym_name_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::elf_sym_name_text(&prefix).ok_or_else(|| "Not an ELF image.".into())
}

fn symtab_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::image_mach::symtab_text(&prefix).ok_or_else(|| "No Mach-O symbol-table command was captured.".into())
}

fn resource_entry_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::resource_entry_text(&prefix).ok_or_else(|| "Not a PE image.".into())
}

fn resource_data_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::resource_data_text(&prefix).ok_or_else(|| "Not a PE image.".into())
}

fn line_entry_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::line_entry_text(&prefix).ok_or_else(|| "Not a PE image.".into())
}

fn elf_note_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::elf_note_text(&prefix).ok_or_else(|| "Not an ELF image.".into())
}

fn nlist_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::image_mach::nlist_text(&prefix).ok_or_else(|| "No Mach-O symbol-table command was captured.".into())
}

fn dyn_name_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::elf_dyn_name_text(&prefix).ok_or_else(|| "Not an ELF image.".into())
}

fn mach_sym_name_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::image_mach::sym_name_text(&prefix).ok_or_else(|| "No Mach-O symbol-table command was captured.".into())
}

fn import_lookup_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::import_lookup_text(&prefix).ok_or_else(|| "Not a PE image.".into())
}

fn bound_stamp_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::bound_stamp_text(&prefix).ok_or_else(|| "Not a PE image.".into())
}

fn export_func_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::export_func_text(&prefix).ok_or_else(|| "Not a PE image.".into())
}

fn tls_callback_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::tls_callback_text(&prefix).ok_or_else(|| "Not a PE image.".into())
}

fn resource_string_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::resource_string_text(&prefix).ok_or_else(|| "Not a PE image.".into())
}

fn mach_section_kind_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::image_mach::mach_section_kind_text(&prefix).ok_or_else(|| "No Mach-O segment command was captured.".into())
}

fn name_ordinal_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::name_ordinal_text(&prefix).ok_or_else(|| "Not a PE image.".into())
}

fn unwind_record_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::unwind_record_text(&prefix).ok_or_else(|| "Not a PE image.".into())
}

fn needed_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::elf_needed_text(&prefix).ok_or_else(|| "Not an ELF image.".into())
}

fn sub_path_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::image_mach::sub_path_text(&prefix).ok_or_else(|| "No Mach-O subframework command was captured.".into())
}

fn soname_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::elf_soname_text(&prefix).ok_or_else(|| "Not an ELF image.".into())
}

fn runpath_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::elf_runpath_text(&prefix).ok_or_else(|| "Not an ELF image.".into())
}

fn cert_header_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::cert_text(&prefix).ok_or_else(|| "Not a PE image.".into())
}

fn delay_stamp_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::delay_stamp_text(&prefix).ok_or_else(|| "Not a PE image.".into())
}

fn init_address_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::elf_init_text(&prefix).ok_or_else(|| "Not an ELF image.".into())
}

fn fini_address_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::elf_fini_text(&prefix).ok_or_else(|| "Not an ELF image.".into())
}

fn tls_index_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::tls_index_text(&prefix).ok_or_else(|| "Not a PE image.".into())
}

fn env_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::image_mach::env_text(&prefix).ok_or_else(|| "No Mach-O environment command was captured.".into())
}

fn symbol_version_report(args: &Json) -> Result<String> {
    let prefix = held_prefix(args)?;
    super::format_records::gnu_symbol_versions(&prefix).ok_or_else(|| "Not an ELF image.".into())
}

fn journal_record(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::journal_record::journal_record(&prefix))
}

fn trace_listing(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::trace_listing::trace_listing(&prefix))
}

fn code_cache(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::code_cache::code_cache(&prefix))
}

fn rust_audit(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::rust_audit::rust_audit(&prefix))
}

fn apple_crash(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::apple_crash::apple_crash(&prefix))
}

fn package_metadata(args: &Json) -> Result<String> {
    use crate::evidence_bundle::admission;
    let path = path_arg(args)?;
    let path_text = text(args, "path");
    let (_len, _, prefix) = read_prefix(&path)?;
    if std::str::from_utf8(&prefix).is_ok_and(|text| text.contains("<!DOCTYPE")) {
        return Err(admission::unsupported_target(
            "inspect_maven_gradle_metadata",
            &path_text,
            "Maven POM declares a document type, which is unsupported.",
            admission::file_snapshot(&path_text),
        ));
    }
    Ok(super::package_metadata::package_metadata(&prefix))
}

fn swift_symbol(args: &Json) -> Result<String> {
    Ok(super::swift_symbol::swift_symbol(&text(args, "symbol")))
}

fn api_contract(args: &Json) -> Result<String> {
    const CONTRACT_BYTES: u64 = 32 * 1024 * 1024;
    let path = path_arg(args)?;
    let max_file = bounded_u64(args, "max_file_bytes", 1_048_576, 64, CONTRACT_BYTES)?;
    let format = optional_text(args, "format")?;
    let detail = optional_text(args, "detail")?.unwrap_or("summary");
    if !matches!(detail, "summary" | "complete") {
        return Err(format!("detail {detail} is not summary or complete"));
    }
    let view = contract_view(args)?;
    let operations_path = optional_text(args, "operations_path")?;
    let (len, _, prefix) = read_captured(&path, max_file, None, true, None)?;
    let text = match std::str::from_utf8(&prefix) {
        Ok(text) => text,
        Err(_) => return Ok("API contract refused: document is not UTF-8. The API was not called.".into()),
    };
    let looks_json = text.trim_start().starts_with('{') || text.trim_start().starts_with('[');
    if let Some(format) = format {
        let graphql = matches!(format, "graphql" | "sdl" | "graphql-sdl");
        let openapi = matches!(format, "openapi" | "json" | "openapi-json");
        if format != "auto" && !graphql && !openapi {
            return Err(format!("format {format} is not supported"));
        }
        if graphql && looks_json {
            return Ok(format!("API contract refused: format {format} does not match the document. The API was not called."));
        }
        if openapi && !looks_json {
            return Ok(format!("API contract refused: format {format} does not match the document. The API was not called."));
        }
    }
    let need_model = view.is_some()
        || operations_path.is_some()
        || matches!(format, Some("graphql" | "sdl" | "graphql-sdl"))
        || detail == "complete"
        || text.len() > 1_048_576;
    if !need_model {
        let mut report = super::api_contract::api_contract(text);
        if prefix.len() as u64 != len {
            report.push_str("\ncoverage partial. The document is longer than max_file_bytes.");
            mark_coverage_partial("The document is longer than max_file_bytes.");
        }
        return Ok(report);
    }
    let parsed = match contract_document(text) {
        Ok(parsed) => parsed,
        Err(reason) => {
            let mut report = format!("API contract refused: {reason}. The API was not called.");
            if prefix.len() as u64 != len {
                report.push_str("\ncoverage partial. The document is longer than max_file_bytes.");
                mark_coverage_partial("The document is longer than max_file_bytes.");
            }
            return Ok(report);
        }
    };
    let mut report = parsed.summary();
    let want_fields = matches!(format, Some("graphql-sdl" | "graphql" | "sdl")) || detail == "complete" || view.is_some();
    if want_fields && !looks_json {
        report.push('\n');
        report.push_str(&parsed.graphql_fields());
    }
    if looks_json && (detail == "complete" || view.as_ref().is_some_and(|view| view.kind == "api-contract")) {
        report.push('\n');
        report.push_str(&parsed.http_operations(None, usize::MAX));
    }
    if let Some(view) = view.as_ref() {
        report.push('\n');
        report.push_str(&parsed.render_view(view));
    }
    if let Some(operations_path) = operations_path {
        if operations_path.contains('\0') {
            return Err("operations_path is invalid".into());
        }
        let (ops_len, _, ops_bytes) = read_captured(Path::new(operations_path), CONTRACT_BYTES, None, false, None)?;
        if ops_bytes.len() as u64 != ops_len {
            return Err(format!("operations_path is {ops_len} bytes, longer than the 32 MiB document budget. Bindings were not returned."));
        }
        let ops_text = std::str::from_utf8(&ops_bytes).map_err(|_| "operations_path is not UTF-8".to_string())?;
        report.push('\n');
        report.push_str(&parsed.bind_operations(ops_text)?);
    }
    if prefix.len() as u64 != len {
        report.push_str("\ncoverage partial. The document is longer than max_file_bytes.");
        mark_coverage_partial("The document is longer than max_file_bytes.");
    }
    Ok(report)
}

fn core_image(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::core_image::core_image(&prefix))
}

fn nupkg_listing(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::nupkg_listing::nupkg_listing(&prefix))
}

fn fuse_bytes(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::fuse_bytes::fuse_bytes(&prefix))
}

fn module_info(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::module_info::module_info(&prefix))
}

fn il2cpp_header(args: &Json) -> Result<String> {
    use crate::evidence_bundle::admission;
    let path = path_arg(args)?;
    let path_text = text(args, "path");
    let (_len, _, prefix) = read_prefix(&path)?;
    let magic = prefix.get(..4).and_then(|slice| <[u8; 4]>::try_from(slice).ok()).map(u32::from_le_bytes);
    if magic != Some(0xFAB1_1BAF) {
        return Err(admission::unsupported_target(
            "inspect_il2cpp_metadata",
            &path_text,
            "unrecognized-magic: the file does not start with the IL2CPP global-metadata magic 0xFAB11BAF; encrypted or non-metadata inputs are not decoded",
            None,
        ));
    }
    Ok(super::il2cpp_header::il2cpp_header(&prefix))
}

fn volume_header(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::volume_header::volume_header(&prefix))
}

fn debug_name(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::debug_name::debug_name(&prefix))
}

fn asset_header(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::asset_header::asset_header(&prefix))
}

fn nvram_entry(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::nvram_entry::nvram_entry(&prefix))
}

fn keyed_marker(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::keyed_marker::keyed_marker(&prefix))
}

fn wasm_section(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::wasm_section::wasm_section(&prefix))
}

fn msf_header(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::msf_header::msf_header(&prefix))
}

fn archive_member(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::archive_member::archive_member(&prefix))
}

fn rsds_path(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::rsds_path::rsds_path(&prefix))
}

fn export_name(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::export_name::export_name(&prefix))
}

fn section_text(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::section_text::section_text(&prefix))
}

fn import_library(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::import_library::import_library(&prefix))
}

fn reloc_block(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::reloc_block::reloc_block(&prefix))
}

fn rich_mark(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::rich_mark::rich_mark(&prefix))
}

fn cab_header(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::cab_header::cab_header(&prefix))
}

fn font_sfnt(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::font_sfnt::font_sfnt(&prefix))
}

fn gzip_header(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::gzip_header::gzip_header(&prefix))
}

fn tar_member(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::tar_member::tar_member(&prefix))
}

fn zstd_frame(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::zstd_frame::zstd_frame(&prefix))
}

fn ole_header(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::ole_header::ole_header(&prefix))
}

fn bzip2_header(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::bzip2_header::bzip2_header(&prefix))
}

fn xz_header(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::xz_header::xz_header(&prefix))
}

fn wav_header(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::wav_header::wav_header(&prefix))
}

fn bmp_header(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::bmp_header::bmp_header(&prefix))
}

fn ogg_page(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::ogg_page::ogg_page(&prefix))
}

fn gif_header(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::gif_header::gif_header(&prefix))
}

fn jpeg_marker(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::jpeg_marker::jpeg_marker(&prefix))
}

fn flac_header(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::flac_header::flac_header(&prefix))
}

fn seven_zip(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::seven_zip::seven_zip(&prefix))
}

fn id3_header(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::id3_header::id3_header(&prefix))
}

fn png_ihdr(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::png_ihdr::png_ihdr(&prefix))
}

fn midi_header(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::midi_header::midi_header(&prefix))
}

fn webp_header(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::webp_header::webp_header(&prefix))
}

fn psd_header(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::psd_header::psd_header(&prefix))
}

fn tiff_header(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::tiff_header::tiff_header(&prefix))
}

fn avi_header(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::avi_header::avi_header(&prefix))
}

fn cpio_header(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::cpio_header::cpio_header(&prefix))
}

fn crx_header(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::crx_header::crx_header(&prefix))
}

fn icc_header(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::icc_header::icc_header(&prefix))
}

fn woff_header(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::woff_header::woff_header(&prefix))
}

fn rpm_header(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::rpm_header::rpm_header(&prefix))
}

fn woff2_header(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::woff2_header::woff2_header(&prefix))
}

fn squash_magic(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::squash_magic::squash_magic(&prefix))
}

fn xar_header(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::xar_header::xar_header(&prefix))
}

fn arj_header(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::arj_header::arj_header(&prefix))
}

fn lzh_header(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::lzh_header::lzh_header(&prefix))
}

fn iso_header(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::iso_header::iso_header(&prefix))
}

fn sit_header(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::sit_header::sit_header(&prefix))
}

fn zoo_header(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::zoo_header::zoo_header(&prefix))
}

fn hqx_header(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::hqx_header::hqx_header(&prefix))
}

fn pack_header(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::pack_header::pack_header(&prefix))
}

fn ext_magic(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::ext_magic::ext_magic(&prefix))
}

fn qcow_header(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::qcow_header::qcow_header(&prefix))
}

fn vhd_header(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::vhd_header::vhd_header(&prefix))
}

fn vhdx_header(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::vhdx_header::vhdx_header(&prefix))
}

fn udf_header(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::udf_header::udf_header(&prefix))
}

fn ntfs_boot(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::ntfs_boot::ntfs_boot(&prefix))
}

fn btrfs_magic(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::btrfs_magic::btrfs_magic(&prefix))
}

fn xfs_magic(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::xfs_magic::xfs_magic(&prefix))
}

fn apfs_magic(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::apfs_magic::apfs_magic(&prefix))
}

fn f2fs_magic(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::f2fs_magic::f2fs_magic(&prefix))
}

fn hfs_magic(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::hfs_magic::hfs_magic(&prefix))
}

fn luks_header(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::luks_header::luks_header(&prefix))
}

fn reiser_magic(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::reiser_magic::reiser_magic(&prefix))
}

fn lvm_label(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::lvm_label::lvm_label(&prefix))
}

fn fat32_type(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::fat32_type::fat32_type(&prefix))
}

fn swap_magic(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::swap_magic::swap_magic(&prefix))
}

fn jfs_magic(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::jfs_magic::jfs_magic(&prefix))
}

fn exfat_type(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::exfat_type::exfat_type(&prefix))
}

fn gpt_header(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::gpt_header::gpt_header(&prefix))
}

fn mbr_signature(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::mbr_signature::mbr_signature(&prefix))
}

fn ocfs_magic(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::ocfs_magic::ocfs_magic(&prefix))
}

fn nilfs_magic(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::nilfs_magic::nilfs_magic(&prefix))
}

fn minix_magic(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::minix_magic::minix_magic(&prefix))
}

fn romfs_magic(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::romfs_magic::romfs_magic(&prefix))
}

fn cram_magic(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::cram_magic::cram_magic(&prefix))
}

fn befs_magic(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::befs_magic::befs_magic(&prefix))
}

fn erofs_magic(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::erofs_magic::erofs_magic(&prefix))
}

fn hpfs_magic(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::hpfs_magic::hpfs_magic(&prefix))
}

fn xiafs_magic(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::xiafs_magic::xiafs_magic(&prefix))
}

fn vxfs_magic(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::vxfs_magic::vxfs_magic(&prefix))
}

fn affs_magic(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::affs_magic::affs_magic(&prefix))
}

fn sysv_magic(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::sysv_magic::sysv_magic(&prefix))
}

fn ubifs_magic(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::ubifs_magic::ubifs_magic(&prefix))
}

fn jffs2_magic(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::jffs2_magic::jffs2_magic(&prefix))
}

fn zonefs_magic(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::zonefs_magic::zonefs_magic(&prefix))
}

fn logfs_magic(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::logfs_magic::logfs_magic(&prefix))
}

fn omfs_magic(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::omfs_magic::omfs_magic(&prefix))
}

fn bfs_magic(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::bfs_magic::bfs_magic(&prefix))
}

fn gfs2_magic(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::gfs2_magic::gfs2_magic(&prefix))
}

fn qnx6_magic(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::qnx6_magic::qnx6_magic(&prefix))
}

fn efs_magic(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::efs_magic::efs_magic(&prefix))
}

fn apm_header(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::apm_header::apm_header(&prefix))
}

fn hs_header(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::hs_header::hs_header(&prefix))
}

fn fat16_type(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::fat16_type::fat16_type(&prefix))
}

fn sun_label(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::sun_label::sun_label(&prefix))
}

fn ufs_magic(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::ufs_magic::ufs_magic(&prefix))
}

fn bsd_label(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::bsd_label::bsd_label(&prefix))
}

fn lz4_frame(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::lz4_frame::lz4_frame(&prefix))
}

fn ar_magic(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::ar_magic::ar_magic(&prefix))
}

fn rar_header(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::rar_header::rar_header(&prefix))
}

fn compress_magic(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::compress_magic::compress_magic(&prefix))
}

fn lha_header(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::lha_header::lha_header(&prefix))
}

fn ace_header(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::ace_header::ace_header(&prefix))
}

fn sqlite_header(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::sqlite_header::sqlite_header(&prefix))
}

fn lzip_header(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::lzip_header::lzip_header(&prefix))
}

fn pcap_header(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::pcap_header::pcap_header(&prefix))
}

fn pcapng_header(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::pcapng_header::pcapng_header(&prefix))
}

fn lzop_header(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::lzop_header::lzop_header(&prefix))
}

fn snappy_header(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::snappy_header::snappy_header(&prefix))
}

fn webm_header(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::webm_header::webm_header(&prefix))
}

fn pdf_header(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::pdf_header::pdf_header(&prefix))
}

fn flv_header(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::flv_header::flv_header(&prefix))
}

fn swf_header(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::swf_header::swf_header(&prefix))
}

fn asf_header(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::asf_header::asf_header(&prefix))
}

fn mp4_header(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (_len, _, prefix) = read_prefix(&path)?;
    Ok(super::mp4_header::mp4_header(&prefix))
}

fn png_observation(image: &super::image_png::Image) -> String {
    let samples = match image.rgba8() {
        Ok(bytes) => format!(" 8-bit samples: {}.", bytes.len()),
        Err(error) => format!(" 8-bit samples were not retained ({error})."),
    };
    format!(
        "PNG image: {} by {} pixels; source sample depth {} bits. Pixels were decoded and were not interpreted.{samples}\n",
        image.width, image.height, image.source_depth
    )
}

fn image_report(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let (len, _, prefix) = read_prefix(&path)?;
    if !prefix.starts_with(b"\x89PNG\r\n\x1a\n") {
        return Err("Not a PNG image.".into());
    }
    if prefix.len() as u64 != len {
        return Ok("PNG signature is present. The file is longer than the examined prefix, so the image was not decoded.\n".into());
    }
    match super::image_png::decode_png(&prefix, &super::image_png::Limits::default()) {
        Ok(image) => Ok(png_observation(&image)),
        Err(error) => Ok(format!("PNG decoding stopped: {error}\n")),
    }
}

fn address_map(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let address = integer_arg(args, "address")?;
    let (len, _, prefix) = read_prefix(&path)?;
    let complete = prefix.len() as u64 == len;
    let (label, regions) = if prefix.starts_with(b"MZ") {
        let observed = super::pe_observation::observe_with_cancel(&prefix, complete, len, &|| false)?;
        ("PE", observed.regions)
    } else if prefix.starts_with(b"\x7fELF") {
        let observed = super::elf_observation::observe_with_cancel(&prefix, complete, len, &|| false)?;
        ("ELF", observed.regions)
    } else if let Some(text) = super::image_mach::map_address(&prefix, address) {
        let mut text = text;
        if !complete {
            text.push_str("\nMapping used the first 4 MiB. A region past that prefix was not examined.");
        }
        return Ok(text);
    } else {
        return Err("address_map reads a PE, ELF, or Mach-O image. This file has none of those headers.".into());
    };
    let mut lines = vec![format!("{label} regions {}", regions.len())];
    let mut hit = None;
    for region in &regions {
        let end = region.address.saturating_add(region.file_size);
        lines.push(format!(
            "va {:#x} file {:#x} bytes {} executable {}",
            region.address, region.offset, region.file_size, region.executable
        ));
        if address >= region.address && address < end {
            let file_offset = region.offset + (address - region.address);
            hit = Some(file_offset);
        }
    }
    match hit {
        Some(file_offset) => lines.push(format!("address {address:#x} file_offset {file_offset:#x}")),
        None if !complete => lines.push(format!("address {address:#x} is not inside a mapped file range among the examined regions; a region declared past the prefix was not examined")),
        None => lines.push(format!("address {address:#x} is not inside a mapped file range")),
    }
    if !complete {
        lines.push("Mapping used the first 4 MiB. A region past that prefix was not examined.".into());
    }
    Ok(lines.join("\n"))
}

pub(crate) fn has_mcp_tool(name: &str) -> bool {
    name == "inspect_model_artifact" || name == "identify_native_toolchain" || name == "inspect_baml" || name == "inspect_windows_shortcut" || name == "inspect_erlang_beam" || name == "inspect_vsix_package" || name == "inspect_deb_package" || name == "inspect_firmware_vector_table" || mapped_report(name).is_some()
}

fn mapped_family_evidence(name: &str, request: &Json, report: &str, account: &ReadAccount) -> Result<Json> {
    let (provider_id, provider_name) = match name {
        "inspect_pe_overlay" => ("rea-pe-overlay", "PE overlay reader"),
        "inspect_pe_unwind_ranges" => ("rea-pe-unwind-ranges", "PE unwind range reader"),
        "inspect_macho_function_starts" => ("rea-macho-function-starts", "Mach-O function start reader"),
        "inspect_esp_nvs" => ("rea-esp-nvs", "NVS partition reader"),
        _ => return Err(format!("{name} is not one of the mapped report readers")),
    };
    let path_text = text(request, "path");
    if path_text.is_empty() || account.digest.len() != 64 {
        return Err(format!("{name} did not record a file path and digest"));
    }
    let file_name = std::path::Path::new(&path_text).file_name().and_then(|name| name.to_str()).unwrap_or("artifact");
    let lines: Vec<Json> = report.lines().map(s).collect();
    let line_count = lines.len();
    let normalized_result = obj(vec![
        ("coverage", s(if account.complete { "complete" } else { "prefix" })),
        ("examined_bytes", Num(account.examined.to_string())),
        ("line_count", Num(line_count.to_string())),
        ("report", s(report)),
        ("source_length", Num(account.length.to_string())),
        ("source_sha256", s(&account.digest)),
    ]);
    let raw_result = obj(vec![("lines", Arr(lines))]);
    let subject = obj(vec![
        ("identity", obj(vec![
            ("kind", s("file")),
            ("sha256", s(&account.digest)),
            ("selection", Null),
            ("format", s("file")),
            ("architecture", Null),
        ])),
        ("name", s(file_name)),
        ("local_path", s(&path_text)),
    ]);
    let provider = obj(vec![
        ("id", s(provider_id)),
        ("name", s(provider_name)),
        ("version", s("1")),
    ]);
    let mut evidence = crate::evidence_bundle::create_evidence_record(
        subject,
        provider,
        "rea.analysis",
        name,
        request.clone(),
        raw_result,
        normalized_result,
        "observed",
        "shipped-artifact",
        Null,
        account.limitations.clone(),
    )?;
    if let Obj(fields) = &mut evidence {
        fields.insert("locations".into(), Arr(vec![obj(vec![
            ("kind", s("artifact-path")),
            ("path", s(&path_text)),
        ])]));
    }
    let evidence_id = crate::evidence_bundle::evidence_id(&evidence);
    if let Obj(fields) = &mut evidence {
        fields.insert("evidence_id".into(), s(&evidence_id));
    }
    crate::evidence_bundle::retain_session_evidence(vec![evidence.clone()], Vec::new())?;
    Ok(evidence)
}

pub(crate) fn call_mcp_tool(
    name: &str, args: &Json, path: Option<&Path>,
    cancelled: &impl Fn() -> bool, progress: &mut impl FnMut(u64, u64),
) -> Result<Json> {
    if cancelled() {
        return Err("Request cancelled".into());
    }
    if name == "inspect_wasm_artifact" {
        let mut request = args.clone();
        if request.get("path").is_err() {
            if let (Obj(fields), Some(path)) = (&mut request, path) { fields.insert("path".into(), s(&path.to_string_lossy())); }
        }
        return crate::wasm_interface::inspect(&request);
    }
    if name == "inspect_model_artifact" {
        return super::ml_graph::call(name, args);
    }
    if name == "identify_native_toolchain" {
        return super::identify_native_toolchain::call(name, args);
    }
    if name == "inspect_baml" {
        return super::inspect_baml::call(name, args);
    }
    if name == "inspect_erlang_beam" {
        return erlang_beam::inspect(args);
    }
    if name == "inspect_vsix_package" {
        return super::vsix_package::inspect(args);
    }
    if name == "inspect_deb_package" {
        return deb_package::inspect(args);
    }
    if name == "inspect_firmware_vector_table" {
        let mut request = args.clone();
        if request.get("path").is_err() {
            if let (Obj(fields), Some(path)) = (&mut request, path) { fields.insert("path".into(), s(&path.to_string_lossy())); }
        }
        return super::firmware_vectors::inspect(&request);
    }
    if name == "inspect_windows_shortcut" {
        let mut request = args.clone();
        if request.get("path").is_err() {
            if let Some(path) = path {
                if let Obj(fields) = &mut request {
                    fields.insert("path".into(), s(&path.to_string_lossy()));
                }
            }
        }
        let mut account = ReadAccount { length: 0, digest: String::new(), examined: 0, complete: false, limitations: Vec::new() };
        let evidence = bind_io(cancelled, progress, &mut account, || shortcut_evidence(&request))?;
        if cancelled() {
            return Err("Request cancelled".into());
        }
        return Ok(evidence);
    }
    let report_of = mapped_report(name).ok_or_else(|| {
        crate::evidence_bundle::admission::capability(
            name,
            "rea-dispatcher",
            "This operation is not available in this build.",
            "No handler is mapped for this operation in this build.",
            None,
        )
    })?;
    let mut request = args.clone();
    if request.get("path").is_err() {
        if let Some(path) = path {
            if let Obj(fields) = &mut request {
                fields.insert("path".into(), s(&path.to_string_lossy()));
            }
        }
    }
    let mut account = ReadAccount { length: 0, digest: String::new(), examined: 0, complete: false, limitations: Vec::new() };
    let report = bind_io(cancelled, progress, &mut account, || report_of(&request))?;
    if cancelled() {
        return Err("Request cancelled".into());
    }
    if report.is_empty() {
        return Err(format!("{name} produced no report"));
    }
    if matches!(name, "inspect_pe_overlay" | "inspect_pe_unwind_ranges" | "inspect_macho_function_starts" | "inspect_esp_nvs") {
        return mapped_family_evidence(name, &request, &report, &account);
    }
    let mut fields = vec![
        ("operation", s(name)),
        ("report", s(&report)),
    ];
    if !account.digest.is_empty() {
        fields.push(("source_length", Num(account.length.to_string())));
        fields.push(("source_sha256", s(&account.digest)));
        fields.push(("examined_bytes", Num(account.examined.to_string())));
        fields.push(("coverage", s(if account.complete { "complete" } else { "prefix" })));
    }
    if !account.limitations.is_empty() {
        fields.push(("limitations", Arr(account.limitations.iter().map(|item| s(item)).collect())));
    }
    if name == "inspect_native_exports" {
        if let Some(export_table) = pe_export_records(&report) {
            fields.push(("exports", export_table));
        }
    }
    let value = obj(fields);
    if name == "inspect_pe_imports" {
        let command = crate::cli::commands()
            .into_iter()
            .find(|command| command.operation == name)
            .ok_or_else(|| format!("No CLI projector is registered for {name}"))?;
        return command.project_mcp_result(&request, value);
    }
    Ok(value)
}

fn pe_export_records(report: &str) -> Option<Json> {
    let header = report.lines().find(|line| line.starts_with("Export directory "))?;
    let image_base = header.split_once(" image_base ")?.1.trim_end_matches('.');
    let mut exports = Vec::new();
    for line in report.lines().filter(|line| line.starts_with("export ")) {
        let (name, row) = line.strip_prefix("export ")?.split_once(" ordinal ")?;
        let (ordinal, row) = row.split_once(" rva ")?;
        let (rva, row) = row.split_once(" address ")?;
        let (address, forwarder) = row.split_once(" forwarder ")?;
        let ordinal = ordinal.parse::<u32>().ok()?;
        let address = if address == "none" { Json::Null } else { s(address) };
        let forwarder = if forwarder == "none" { Json::Null } else { s(forwarder) };
        exports.push(obj(vec![
            ("name", s(name)),
            ("ordinal", Num(ordinal.to_string())),
            ("rva", s(rva)),
            ("address", address),
            ("forwarder", forwarder),
        ]));
    }
    Some(obj(vec![
        ("image_base", s(image_base)),
        ("items", Arr(exports)),
    ]))
}

fn examined_bytes(args: &Json, default_limit: u64) -> Result<(u64, String, Vec<u8>, bool)> {
    let path = path_arg(args)?;
    let limit = optional_u64(args, "max_file_bytes")?.unwrap_or(default_limit).clamp(64, 536_870_912);
    let (len, digest, bytes) = read_limited(&path, limit.min(OVERVIEW_PREFIX as u64), None)?;
    let complete = bytes.len() as u64 == len;
    Ok((len, digest, bytes, complete))
}

fn pe_import_report(args: &Json) -> Result<(Vec<u8>, String)> {
    let max_dlls = optional_u64(args, "max_dlls")?.unwrap_or(4096).clamp(1, 4096) as usize;
    let max_functions = optional_u64(args, "max_functions")?.unwrap_or(262_144).clamp(1, 262_144) as usize;
    let (_len, digest, bytes, complete) = examined_bytes(args, OVERVIEW_PREFIX as u64)?;
    let image = pe_view(&bytes).ok_or("Not a PE image.")?;
    let mut lines = vec![format!("PE imports. SHA-256 {digest}.")];
    if !complete {
        lines.push("The import walk used the examined prefix, not the whole file.".into());
    }
    let mut functions = 0usize;
    let mut dlls = 0usize;
    if let Some((rva, _)) = image.directory(1) {
        let mut cursor = rva;
        while dlls < max_dlls {
            let Some(off) = image.rva(cursor, 20) else { break };
            let oft = pe_u32(&bytes, off);
            let name_rva = pe_u32(&bytes, off + 12);
            let ft = pe_u32(&bytes, off + 16);
            if oft == 0 && name_rva == 0 && ft == 0 {
                break;
            }
            let name = image.cstr(&bytes, name_rva).unwrap_or_else(|| "name unavailable".into());
            lines.push(format!("import {dlls} {name}"));
            dlls += 1;
            let table = if oft != 0 { oft } else { ft };
            let word = if image.wide { 8 } else { 4 };
            let mut slot = table;
            while functions < max_functions {
                let Some(entry) = image.rva(slot, word) else {
                    lines.push("  lookup entry was not captured".into());
                    break;
                };
                let value = if image.wide { pe_u64(&bytes, entry) } else { pe_u32(&bytes, entry) as u64 };
                if value == 0 {
                    break;
                }
                let ordinal_bit = if image.wide { 1u64 << 63 } else { 1u64 << 31 };
                if value & ordinal_bit != 0 {
                    lines.push(format!("  ordinal {}", value & 0xffff));
                } else if let Some(text) = image.cstr(&bytes, (value as u32).saturating_add(2)) {
                    lines.push(format!("  {text}"));
                } else {
                    lines.push(format!("  name at {value:#x} was not captured"));
                }
                functions += 1;
                slot = slot.saturating_add(word);
            }
            if functions >= max_functions {
                lines.push(format!("Function budget {max_functions} was exhausted."));
                break;
            }
            cursor = cursor.saturating_add(20);
        }
        if dlls >= max_dlls {
            lines.push(format!("DLL budget {max_dlls} was exhausted."));
        }
    } else {
        lines.push("Import directory is not in the declared data directories.".into());
    }
    lines.push(format!("listed_dlls {dlls}"));
    lines.push(format!("listed_functions {functions}"));
    Ok((bytes, lines.join("\n")))
}

struct PeView {
    wide: bool,
    image_base: u64,
    sections: Vec<(u64, u64, u64, u64)>,
    directories: Vec<(u32, u32)>,
}

impl PeView {
    fn directory(&self, index: usize) -> Option<(u32, u32)> {
        self.directories.get(index).copied().filter(|(rva, _)| *rva != 0)
    }
    fn rva(&self, rva: u32, len: u32) -> Option<usize> {
        let rva = rva as u64;
        let len = len as u64;
        for &(start, span, raw, raw_size) in &self.sections {
            if rva < start || rva - start >= span.min(raw_size) || len > raw_size - (rva - start) {
                continue;
            }
            return usize::try_from(raw + (rva - start)).ok();
        }
        None
    }
    fn cstr(&self, bytes: &[u8], rva: u32) -> Option<String> {
        let at = self.rva(rva, 1)?;
        let end = bytes[at..].iter().position(|byte| *byte == 0).unwrap_or(0).min(256);
        let text = String::from_utf8_lossy(&bytes[at..at + end]).trim().to_string();
        (!text.is_empty()).then_some(text)
    }
}

fn pe_view(bytes: &[u8]) -> Option<PeView> {
    if bytes.len() < 0x40 || &bytes[..2] != b"MZ" {
        return None;
    }
    let lfanew = u32::from_le_bytes(bytes.get(0x3c..0x40)?.try_into().ok()?) as usize;
    let pe = bytes.get(lfanew..)?;
    if pe.len() < 24 + 2 || &pe[..4] != b"PE\0\0" {
        return None;
    }
    let sections = u16::from_le_bytes([pe[6], pe[7]]) as usize;
    let optional = u16::from_le_bytes([pe[20], pe[21]]) as usize;
    let magic = u16::from_le_bytes(pe.get(24..26)?.try_into().ok()?);
    let data_at = match magic {
        0x10b => 96,
        0x20b => 112,
        _ => return None,
    };
    let opt = pe.get(24..24 + optional)?;
    if opt.len() < data_at + 8 {
        return None;
    }
    let image_base = match magic {
        0x10b => u32::from_le_bytes(opt.get(28..32)?.try_into().ok()?) as u64,
        0x20b => u64::from_le_bytes(opt.get(24..32)?.try_into().ok()?),
        _ => return None,
    };
    let count = u32::from_le_bytes(opt.get(data_at - 4..data_at)?.try_into().ok()?) as usize;
    let mut directories = Vec::new();
    for index in 0..count.min(16) {
        let at = data_at + index * 8;
        let Some(pair) = opt.get(at..at + 8) else { break };
        directories.push((u32::from_le_bytes(pair[..4].try_into().ok()?), u32::from_le_bytes(pair[4..].try_into().ok()?)));
    }
    let mut mapped = Vec::new();
    for index in 0..sections.min(96) {
        let at = 24 + optional + index * 40;
        let row = pe.get(at..at + 40)?;
        let virtual_size = u32::from_le_bytes(row[8..12].try_into().ok()?) as u64;
        let rva = u32::from_le_bytes(row[12..16].try_into().ok()?) as u64;
        let raw_size = u32::from_le_bytes(row[16..20].try_into().ok()?) as u64;
        let raw = u32::from_le_bytes(row[20..24].try_into().ok()?) as u64;
        mapped.push((rva, virtual_size.max(raw_size), raw, raw_size));
    }
    Some(PeView { wide: magic == 0x20b, image_base, sections: mapped, directories })
}

fn pe_u32(bytes: &[u8], at: usize) -> u32 {
    bytes.get(at..at + 4).and_then(|raw| raw.try_into().ok()).map(u32::from_le_bytes).unwrap_or(0)
}

fn pe_u16(bytes: &[u8], at: usize) -> u16 {
    bytes.get(at..at + 2).and_then(|raw| raw.try_into().ok()).map(u16::from_le_bytes).unwrap_or(0)
}

fn pe_u64(bytes: &[u8], at: usize) -> u64 {
    bytes.get(at..at + 8).and_then(|raw| raw.try_into().ok()).map(u64::from_le_bytes).unwrap_or(0)
}

fn native_exports(args: &Json) -> Result<String> {
    let detail = match optional_text(args, "detail")?.unwrap_or("complete") {
        "summary" | "complete" => optional_text(args, "detail")?.unwrap_or("complete"),
        other => return Err(format!("detail must be summary or complete, not {other}")),
    };
    let path = path_arg(args)?;
    let limit = optional_u64(args, "max_file_bytes")?.unwrap_or(256 * 1024 * 1024).clamp(64, 536_870_912);
    let (len, digest, bytes) = read_limited(&path, limit, None)?;
    let complete = bytes.len() as u64 == len;
    if bytes.starts_with(b"MZ") {
        let mut text = pe_export_report(&bytes)
            .or_else(|| super::format_records::standard_exports(&bytes))
            .ok_or("Not a PE image.")?;
        text.push_str(&format!("\nSHA-256 {digest}\n"));
        if !complete {
            text.push_str("Export names came from the examined prefix.\n");
        }
        if detail == "summary" {
            let rows = text.lines().filter(|line| line.starts_with("export ")).count();
            return Ok(format!("PE export summary. rows {rows}. SHA-256 {digest}. Pass detail complete for each name.\n"));
        }
        return Ok(text);
    }
    if bytes.starts_with(b"\x7fELF") {
        let mut text = elf_complete_symbol_report(&bytes).unwrap_or_else(|| "ELF symbols were not read.\n".into());
        text.push_str(&format!("\nSHA-256 {digest}\n"));
        if !complete {
            text.push_str("ELF names came from the examined prefix.\n");
        }
        if detail == "summary" {
            let rows = text.lines().filter(|line| line.contains(" symbol ")).count();
            return Ok(format!("ELF export summary. rows {rows}. SHA-256 {digest}. Pass detail complete for each name. Mach-O exports are read by inspect_macho.\n"));
        }
        text.push_str("Defined dynamic and static names are listed. Mach-O exports are read by inspect_macho.\n");
        return Ok(text);
    }
    if super::image_mach::recognized(&bytes) {
        return Err("Mach-O exports are read by inspect_macho.".into());
    }
    Err("Not a PE or ELF image.".into())
}

fn elf_complete_symbol_report(bytes: &[u8]) -> Option<String> {
    let original = super::format_records::elf_symbols(bytes)?;
    let (symbols, truncated) = elf_dynamic_symbols(bytes)?;
    if symbols.is_empty() {
        return Some(original);
    }
    let mut lines = original
        .lines()
        .filter(|line| !line.starts_with("dynamic symbol ") && *line != "partial: symbol budget 64 was exhausted")
        .map(str::to_owned)
        .collect::<Vec<_>>();
    let insertion = lines.iter().position(|line| line.starts_with("ELF symbols."))?.saturating_add(1);
    let mut dynamic_lines = symbols
        .iter()
        .filter(|symbol| symbol.section_index != 0 && matches!(symbol.binding, 1 | 2))
        .map(|symbol| format!("dynamic symbol {} value {:#x}", symbol.name, symbol.value))
        .collect::<Vec<_>>();
    if truncated {
        dynamic_lines.push(format!("partial: dynamic symbol budget {ELF_SYMBOL_BUDGET} was exhausted"));
    }
    lines.splice(insertion..insertion, dynamic_lines);
    Some(lines.join("\n"))
}

fn pe_export_report(bytes: &[u8]) -> Option<String> {
    let image = pe_view(bytes)?;
    let Some((directory_rva, directory_size)) = image.directory(0) else {
        return Some("Export directory is not in the declared data directories.\n".into());
    };
    if directory_size < 40 {
        return Some("Export directory is absent or shorter than its header.\n".into());
    }
    let directory_at = image.rva(directory_rva, 40)?;
    let library_rva = pe_u32(bytes, directory_at + 12);
    let library = image.cstr(bytes, library_rva).unwrap_or_else(|| "name unavailable".into());
    let ordinal_base = pe_u32(bytes, directory_at + 16);
    let function_count = pe_u32(bytes, directory_at + 20);
    let name_count = pe_u32(bytes, directory_at + 24);
    let functions_rva = pe_u32(bytes, directory_at + 28);
    let names_rva = pe_u32(bytes, directory_at + 32);
    let ordinals_rva = pe_u32(bytes, directory_at + 36);
    let directory_end = (directory_rva as u64).checked_add(directory_size as u64)?;
    let mut lines = vec![format!(
        "Export directory {library}; base {ordinal_base}; functions {function_count}; names {name_count}; image_base {:#x}.",
        image.image_base,
    )];
    let listed = name_count.min(64);
    for index in 0..listed {
        let name_offset = names_rva.checked_add(index.checked_mul(4)?)?;
        let name_ptr = image.rva(name_offset, 4).map(|at| pe_u32(bytes, at)).unwrap_or(0);
        let export_name = image.cstr(bytes, name_ptr).unwrap_or_else(|| "name unavailable".into());
        let ordinal_offset = ordinals_rva.checked_add(index.checked_mul(2)?)?;
        let Some(ordinal_at) = image.rva(ordinal_offset, 2) else {
            lines.push(format!("export {export_name} ordinal unavailable rva unavailable address none forwarder none"));
            continue;
        };
        let ordinal_index = pe_u16(bytes, ordinal_at) as u32;
        let ordinal = ordinal_base.saturating_add(ordinal_index);
        if ordinal_index >= function_count {
            lines.push(format!("export {export_name} ordinal {ordinal} rva unavailable address none forwarder none"));
            continue;
        }
        let Some(function_offset) = functions_rva.checked_add(ordinal_index.checked_mul(4)?) else {
            lines.push(format!("export {export_name} ordinal {ordinal} rva unavailable address none forwarder none"));
            continue;
        };
        let Some(function_at) = image.rva(function_offset, 4) else {
            lines.push(format!("export {export_name} ordinal {ordinal} rva unavailable address none forwarder none"));
            continue;
        };
        let target_rva = pe_u32(bytes, function_at);
        let target_is_forwarder = target_rva != 0
            && (target_rva as u64) >= directory_rva as u64
            && (target_rva as u64) < directory_end;
        if target_is_forwarder {
            let forwarder = image.rva(target_rva, 1).and_then(|at| {
                let directory_remaining = usize::try_from(directory_end - target_rva as u64).ok()?;
                let file_remaining = bytes.len().checked_sub(at)?;
                let limit = directory_remaining.min(file_remaining).min(4096);
                let slice = bytes.get(at..at.checked_add(limit)?)?;
                let end = slice.iter().position(|byte| *byte == 0)?;
                let value = String::from_utf8_lossy(&slice[..end]).trim().to_owned();
                (!value.is_empty()).then_some(value)
            });
            lines.push(format!(
                "export {export_name} ordinal {ordinal} rva {target_rva:#x} address none forwarder {}",
                forwarder.unwrap_or_else(|| "invalid".into()),
            ));
        } else if target_rva == 0 {
            lines.push(format!("export {export_name} ordinal {ordinal} rva 0x0 address none forwarder none"));
        } else if let Some(address) = image.image_base.checked_add(target_rva as u64) {
            lines.push(format!(
                "export {export_name} ordinal {ordinal} rva {target_rva:#x} address {address:#x} forwarder none"
            ));
        } else {
            lines.push(format!("export {export_name} ordinal {ordinal} rva {target_rva:#x} address unavailable forwarder none"));
        }
    }
    if name_count > listed {
        lines.push(format!("Listed {listed} of {name_count} export names."));
    }
    Some(lines.join("\n"))
}

fn sqlite_report(args: &Json) -> Result<String> {
    use crate::evidence_bundle::admission;
    let path = path_arg(args)?;
    let scope = match optional_text(args, "schema_scope")?.unwrap_or("inventory") {
        "inventory" | "selected_table" | "database" => optional_text(args, "schema_scope")?.unwrap_or("inventory"),
        other => return Err(format!("schema_scope must be inventory, selected_table, or database, not {other}")),
    };
    let table = optional_text(args, "table")?;
    if matches!(scope, "selected_table") && table.is_none() {
        return Err("schema_scope selected_table requires table".into());
    }
    if args.get("row_limit").is_ok() && table.is_none() {
        return Err(admission::analysis_input(
            "inspect_sqlite_database",
            vec![admission::issue(
                admission::text_path(&["row_limit"]),
                "invalid_value",
                Some("row_limit requires an explicit table selection"),
                None,
                None,
            )],
            None,
        ));
    }
    if (args.get("row_offset").is_ok() || args.get("columns").is_ok()) && table.is_none() {
        return Err("row and column selection requires table".into());
    }
    let row_limit = optional_u64(args, "row_limit")?.unwrap_or(20).clamp(1, 10_000) as usize;
    let row_offset = optional_u64(args, "row_offset")?.unwrap_or(0) as usize;
    let columns = match args.get("columns") {
        Err(_) | Ok(Null) => Vec::new(),
        Ok(Arr(items)) => {
            if items.len() > 64 {
                return Err("columns accepts at most 64 names".into());
            }
            items.iter().map(|item| {
                let name = item.text()?.to_owned();
                if name.chars().count() > 256 {
                    return Err("a column name exceeds 256 characters".into());
                }
                Ok(name)
            }).collect::<Result<Vec<_>>>()?
        }
        Ok(_) => return Err("columns must be an array of text".into()),
    };
    let started = std::time::Instant::now();
    let timeout = optional_u64(args, "worker_timeout_ms")?.map(|ms| std::time::Duration::from_millis(ms.min(2_147_483_647)));
    let deadline = timeout.map(|limit| started + limit);
    let (len, digest, bytes) = read_captured(&path, OVERVIEW_PREFIX as u64, None, true, deadline)?;
    sqlite_deadline(started, timeout)?;
    if bytes.len() < 100 || &bytes[..16] != b"SQLite format 3\0" {
        return Err("Not a database file.".into());
    }
    let page = match u16::from_be_bytes([bytes[16], bytes[17]]) {
        1 => 65536usize,
        value => value as usize,
    };
    if page < 512 || page > 65536 || !page.is_power_of_two() {
        return Ok(format!("SQLite page size {page} is outside the supported range, so records were not read.\nSHA-256 {digest}\n"));
    }
    let wal = std::path::PathBuf::from(format!("{}-wal", path.display()));
    let wal_note = if wal.is_file() {
        let (wal_len, wal_digest, wal_bytes) = read_captured(&wal, OVERVIEW_PREFIX as u64, None, false, deadline)?;
        let magic = wal_bytes.len() >= 4 && (wal_bytes[..4] == [0x37, 0x7f, 0x06, 0x82] || wal_bytes[..4] == [0x37, 0x7f, 0x06, 0x83]);
        if magic {
            format!("WAL {wal_len} bytes SHA-256 {wal_digest}. WAL frames were hashed and were not applied to the snapshot.\n")
        } else {
            format!("Sibling file is {wal_len} bytes SHA-256 {wal_digest} and is not a write-ahead log. Its bytes were not treated as WAL frames.\n")
        }
    } else {
        "No sibling WAL file was present.\n".into()
    };
    let mut report = format!("SQLite length {len} SHA-256 {digest}\npage {page}\n{wal_note}");
    let complete = bytes.len() as u64 == len;
    if !complete {
        report.push_str("The database is longer than the examined prefix, so the schema and table walk used the examined prefix, not the whole file.\n");
        mark_coverage_partial("The database is longer than the examined prefix.");
    }
    if bytes.len() < page {
        report.push_str("Schema page 1 is not complete in the examined bytes, so records were not read.\n");
        return Ok(report);
    }
    let schema = sqlite_table_rows(&bytes, page, 1, 0, 4096, &[], &[], started, timeout)?;
    let listed = if scope == "inventory" { schema.iter().take(32).cloned().collect::<Vec<_>>() } else { schema.clone() };
    report.push_str(&format!("schema_rows {} shown {}\n", schema.len(), listed.len()));
    for row in &listed {
        report.push_str(&format!("schema {}\n", row.join(" | ")));
    }
    if scope == "inventory" && schema.len() > listed.len() {
        report.push_str("Inventory shows the first 32 schema rows. schema_scope database lists the examined schema rows.\n");
    }
    if let Some(table) = table {
        let root = schema.iter().find_map(|row| {
            (row.get(1).map(String::as_str) == Some(table) || row.get(2).map(String::as_str) == Some(table))
                .then(|| row.get(3).and_then(|value| value.parse::<usize>().ok()))
                .flatten()
        });
        let Some(root) = root else {
            report.push_str(&format!("Table {table} was not in the examined schema.\n"));
            return Ok(report);
        };
        if scope == "selected_table" {
            report.push_str(&format!("selected_table {table} root_page {root}\n"));
        }
        let declared = schema.iter().find_map(|row| {
            let matches = row.get(1).map(String::as_str) == Some(table) || row.get(2).map(String::as_str) == Some(table);
            matches.then(|| row.last().map(|sql| sqlite_declared_columns(sql)).unwrap_or_default())
        }).unwrap_or_default();
        let rows = sqlite_table_rows(&bytes, page, root, row_offset, row_limit, &columns, &declared, started, timeout)?;
        report.push_str(&format!("table {table} row_offset {row_offset} row_limit {row_limit} returned {}\n", rows.len()));
        for row in rows {
            report.push_str(&format!("row {}\n", row.join(" | ")));
        }
    }
    Ok(report)
}

fn sqlite_deadline(started: std::time::Instant, timeout: Option<std::time::Duration>) -> Result<()> {
    io_stop()?;
    if timeout.is_some_and(|limit| started.elapsed() > limit) {
        return Err("worker_timeout_ms elapsed before the database read finished".into());
    }
    Ok(())
}

fn sqlite_declared_columns(sql: &str) -> Vec<String> {
    let Some(open) = sql.find('(') else { return Vec::new() };
    let chars: Vec<char> = sql[open + 1..].chars().collect();
    let mut names = Vec::new();
    let mut index = 0usize;
    while index < chars.len() && names.len() < 64 {
        while index < chars.len() && chars[index].is_whitespace() {
            index += 1;
        }
        if index >= chars.len() || chars[index] == ')' {
            break;
        }
        let name = if matches!(chars[index], '"' | '`' | '\'' | '[') {
            let end_mark = if chars[index] == '[' { ']' } else { chars[index] };
            index += 1;
            let start = index;
            while index < chars.len() && chars[index] != end_mark {
                index += 1;
            }
            let name: String = chars[start..index].iter().collect();
            if index < chars.len() {
                index += 1;
            }
            name
        } else {
            let start = index;
            while index < chars.len() && (chars[index].is_ascii_alphanumeric() || chars[index] == '_') {
                index += 1;
            }
            chars[start..index].iter().collect()
        };
        let skip_definition = name.eq_ignore_ascii_case("constraint")
            || name.eq_ignore_ascii_case("primary")
            || name.eq_ignore_ascii_case("unique")
            || name.eq_ignore_ascii_case("check")
            || name.eq_ignore_ascii_case("foreign");
        if !name.is_empty() && !skip_definition {
            names.push(name);
        }
        let mut depth = 0i32;
        while index < chars.len() {
            match chars[index] {
                '(' => depth += 1,
                ')' if depth == 0 => return names,
                ')' => depth -= 1,
                ',' if depth == 0 => {
                    index += 1;
                    break;
                }
                _ => {}
            }
            index += 1;
        }
    }
    names
}

fn sqlite_table_rows(
    bytes: &[u8], page_size: usize, root: usize, skip: usize, limit: usize, columns: &[String],
    declared: &[String], started: std::time::Instant, timeout: Option<std::time::Duration>,
) -> Result<Vec<Vec<String>>> {
    let mut out = Vec::new();
    let mut seen = 0usize;
    let mut pages = vec![root];
    let mut walked = 0usize;
    while let Some(page_no) = pages.pop() {
        sqlite_deadline(started, timeout)?;
        walked += 1;
        if walked > 256 || page_no == 0 {
            break;
        }
        let start = page_no.saturating_sub(1).checked_mul(page_size).ok_or("SQLite page offset overflow")?;
        let Some(page) = bytes.get(start..start + page_size.min(bytes.len().saturating_sub(start))) else {
            break;
        };
        if page.len() < page_size {
            break;
        }
        let header = if page_no == 1 { 100 } else { 0 };
        let kind = page[header];
        let cells = u16::from_be_bytes([page[header + 3], page[header + 4]]) as usize;
        let interior = matches!(kind, 0x05 | 0x02);
        let pointer = header + if interior { 12 } else { 8 };
        if interior {
            let right = u32::from_be_bytes(page[header + 8..header + 12].try_into().unwrap()) as usize;
            pages.push(right);
        }
        for index in 0..cells.min(4096) {
            let at = pointer + index * 2;
            if at + 2 > page.len() {
                break;
            }
            let cell = u16::from_be_bytes([page[at], page[at + 1]]) as usize;
            if interior {
                if cell + 4 <= page.len() {
                    pages.push(u32::from_be_bytes(page[cell..cell + 4].try_into().unwrap()) as usize);
                }
                continue;
            }
            if kind != 0x0d || cell >= page.len() {
                continue;
            }
            if seen >= skip && out.len() < limit {
                out.push(sqlite_record(&page[cell..], columns, declared));
            }
            seen += 1;
            if out.len() >= limit {
                return Ok(out);
            }
        }
    }
    Ok(out)
}

fn sqlite_record(cell: &[u8], columns: &[String], declared: &[String]) -> Vec<String> {
    let mut at = 0usize;
    let (_, next) = sqlite_varint(cell, at);
    at = next;
    let (_, next) = sqlite_varint(cell, at);
    at = next;
    let (header, header_end) = sqlite_varint(cell, at);
    if header < 1 || header as usize > cell.len().saturating_sub(at) {
        return vec!["record header was not captured".into()];
    }
    let header_len = header as usize;
    let mut types = Vec::new();
    let header_stop = at + header_len;
    let mut type_at = header_end;
    while type_at < header_stop && type_at < cell.len() {
        let (serial, next) = sqlite_varint(cell, type_at);
        if next <= type_at {
            break;
        }
        types.push(serial);
        type_at = next;
    }
    let mut values = Vec::new();
    let mut body = header_stop;
    for serial in types {
        let (text, used) = sqlite_value(cell, body, serial);
        values.push(text);
        body = body.saturating_add(used);
    }
    if columns.is_empty() {
        values
    } else {
        columns.iter().map(|name| {
            let value = declared.iter().position(|column| column.eq_ignore_ascii_case(name))
                .and_then(|index| values.get(index))
                .cloned()
                .unwrap_or_else(|| "absent".into());
            format!("{name}={value}")
        }).collect()
    }
}

fn sqlite_varint(bytes: &[u8], mut at: usize) -> (u64, usize) {
    let mut value = 0u64;
    for shift in 0..9 {
        let Some(byte) = bytes.get(at).copied() else { return (value, at) };
        at += 1;
        if shift == 8 {
            return (value << 8 | byte as u64, at);
        }
        value = value << 7 | (byte & 0x7f) as u64;
        if byte & 0x80 == 0 {
            return (value, at);
        }
    }
    (value, at)
}

fn sqlite_value(bytes: &[u8], at: usize, serial: u64) -> (String, usize) {
    let take = |len: usize| bytes.get(at..at + len).map(|raw| (raw, len));
    match serial {
        0 => ("null".into(), 0),
        1 => take(1).map(|(raw, len)| ((raw[0] as i8).to_string(), len)).unwrap_or(("truncated".into(), 0)),
        2 => take(2).map(|(raw, len)| (i16::from_be_bytes([raw[0], raw[1]]).to_string(), len)).unwrap_or(("truncated".into(), 0)),
        3 => take(3).map(|(raw, len)| {
            let mut wide = i32::from_be_bytes([0, raw[0], raw[1], raw[2]]);
            if wide & 0x80_0000 != 0 {
                wide |= !0xff_ffff;
            }
            (wide.to_string(), len)
        }).unwrap_or(("truncated".into(), 0)),
        4 => take(4).map(|(raw, len)| (i32::from_be_bytes(raw.try_into().unwrap()).to_string(), len)).unwrap_or(("truncated".into(), 0)),
        5 => take(6).map(|(raw, len)| (format!("0x{}", raw.iter().map(|byte| format!("{byte:02x}")).collect::<String>()), len)).unwrap_or(("truncated".into(), 0)),
        6 => take(8).map(|(raw, len)| (i64::from_be_bytes(raw.try_into().unwrap()).to_string(), len)).unwrap_or(("truncated".into(), 0)),
        7 => take(8).map(|(raw, len)| (f64::from_be_bytes(raw.try_into().unwrap()).to_string(), len)).unwrap_or(("truncated".into(), 0)),
        8 => ("0".into(), 0),
        9 => ("1".into(), 0),
        other if other >= 12 && other % 2 == 0 => {
            let len = ((other - 12) / 2) as usize;
            let shown = len.min(64);
            let text = bytes.get(at..at + shown).map(|raw| format!("blob {len} {}", raw.iter().map(|byte| format!("{byte:02x}")).collect::<String>())).unwrap_or_else(|| "truncated blob".into());
            (text, len.min(bytes.len().saturating_sub(at)))
        }
        other if other >= 13 => {
            let len = ((other - 13) / 2) as usize;
            let available = bytes.len().saturating_sub(at);
            let present = len.min(available);
            let shown = present.min(4096);
            let body = bytes.get(at..at.saturating_add(shown)).map(|raw| String::from_utf8_lossy(raw).replace(['\n', '\r'], " ")).unwrap_or_default();
            let text = if shown < len {
                format!("{body} [truncated after {shown} of {len} bytes]")
            } else {
                body
            };
            (text, present)
        }
        _ => ("unsupported serial type".into(), 0),
    }
}

fn align4(at: usize) -> Option<usize> {
    at.checked_add(3).map(|value| value & !3)
}

fn display_bytes(bytes: &[u8]) -> String {
    match std::str::from_utf8(bytes) {
        Ok(text) => text.to_string(),
        Err(_) => format!("non-utf8 {}", bytes.iter().map(|byte| format!("{byte:02x}")).collect::<String>()),
    }
}

fn device_tree_from(bytes: &[u8], max_nodes: usize, max_properties: usize, max_depth: usize, detail: bool) -> Result<String> {
    if bytes.len() < 40 || u32::from_be_bytes(bytes[0..4].try_into().unwrap()) != 0xd00d_feed {
        return Err("Not a flattened device tree.".into());
    }
    let total = u32::from_be_bytes(bytes[4..8].try_into().unwrap()) as usize;
    let off_struct = u32::from_be_bytes(bytes[8..12].try_into().unwrap()) as usize;
    let off_strings = u32::from_be_bytes(bytes[12..16].try_into().unwrap()) as usize;
    let off_rsv = u32::from_be_bytes(bytes[16..20].try_into().unwrap()) as usize;
    let version = u32::from_be_bytes(bytes[20..24].try_into().unwrap());
    if version < 16 {
        return Err(format!("Flattened device tree version {version} is below v16. The structure was not walked."));
    }
    if total < 40 || total > bytes.len() {
        return Err(format!("devicetree totalsize {total} does not fit the {} byte file. The tree was not returned.", bytes.len()));
    }
    let header_end = if version >= 17 { 40 } else { 36 };
    if off_struct < header_end || off_struct > total {
        return Err("devicetree structure offset is outside the header. The tree was not returned.".into());
    }
    let size_strings = u32::from_be_bytes(bytes[32..36].try_into().unwrap()) as usize;
    let size_struct = if version >= 17 { Some(u32::from_be_bytes(bytes[36..40].try_into().unwrap()) as usize) } else { None };
    let struct_end = if let Some(size) = size_struct {
        off_struct.checked_add(size).ok_or("devicetree structure offset overflows")?
    } else {
        total
    };
    if struct_end > total {
        return Err("devicetree structure block does not fit the declared totalsize. The tree was not returned.".into());
    }
    let strings_end = off_strings.checked_add(size_strings).ok_or("devicetree string block overflows")?.min(total);
    let mut reservations = 0usize;
    if off_rsv.saturating_add(16) <= total {
        let mut at = off_rsv;
        loop {
            io_stop()?;
            if reservations == 4096 {
                return Err("memory reservation budget 4096 was exhausted before the terminator. The tree was not returned.".into());
            }
            let end = at.checked_add(16).ok_or("memory reservation offset overflows")?;
            if end > total {
                return Err("memory reservation block ended before its terminator. The tree was not returned.".into());
            }
            let addr = u64::from_be_bytes(bytes[at..at + 8].try_into().unwrap());
            let size = u64::from_be_bytes(bytes[at + 8..at + 16].try_into().unwrap());
            at = end;
            if addr == 0 && size == 0 {
                break;
            }
            reservations += 1;
        }
    }
    let mut lines = vec![format!(
        "Flattened device tree version {version}; totalsize {total}; struct {} at {off_struct:#x}; strings {size_strings} at {off_strings:#x}; memory reservations {reservations}.",
        size_struct.map(|size| size.to_string()).unwrap_or_else(|| "until end".into())
    )];
    let mut at = off_struct;
    let mut nodes = 0usize;
    let mut properties = 0usize;
    let mut depth = 0usize;
    let mut saw_end = false;
    while at + 4 <= struct_end {
        io_stop()?;
        let token = u32::from_be_bytes(bytes[at..at + 4].try_into().unwrap());
        at += 4;
        match token {
            1 => {
                if nodes == max_nodes {
                    return Err(format!("max_nodes {max_nodes} was exhausted before the devicetree structure ended. The tree was not returned."));
                }
                if depth == max_depth {
                    return Err(format!("max_depth {max_depth} was exhausted before the devicetree structure ended. The tree was not returned."));
                }
                let start = at;
                let mut terminated = false;
                while at < struct_end && at - start < 4096 {
                    if bytes[at] == 0 {
                        terminated = true;
                        break;
                    }
                    at += 1;
                }
                if !terminated {
                    return Err("devicetree node name is not terminated. The tree was not returned.".into());
                }
                let name = display_bytes(&bytes[start..at]);
                at += 1;
                at = align4(at).ok_or("devicetree node name alignment overflows")?;
                if at > struct_end {
                    return Err("devicetree node name alignment passes the structure. The tree was not returned.".into());
                }
                depth += 1;
                nodes += 1;
                if detail {
                    lines.push(format!("node {name}"));
                }
            }
            2 => {
                if depth == 0 {
                    return Err("devicetree end-node has no open node. The tree was not returned.".into());
                }
                depth -= 1;
            }
            3 => {
                if properties == max_properties {
                    return Err(format!("max_properties {max_properties} was exhausted before the devicetree structure ended. The tree was not returned."));
                }
                if at + 8 > struct_end {
                    return Err("devicetree property header continues past the structure. The tree was not returned.".into());
                }
                let len = u32::from_be_bytes(bytes[at..at + 4].try_into().unwrap()) as usize;
                let nameoff = u32::from_be_bytes(bytes[at + 4..at + 8].try_into().unwrap()) as usize;
                at += 8;
                let name = fdt_name(bytes, off_strings, strings_end, nameoff);
                let value_at = at;
                at = at.checked_add(len).ok_or("devicetree property length overflows")?;
                if at > struct_end {
                    return Err("devicetree property value continues past the structure. The tree was not returned.".into());
                }
                at = align4(at).ok_or("devicetree property alignment overflows")?;
                if at > struct_end {
                    return Err("devicetree property alignment passes the structure. The tree was not returned.".into());
                }
                properties += 1;
                if detail {
                    let shown = len.min(32);
                    let hex: String = bytes[value_at..value_at + shown].iter().map(|byte| format!("{byte:02x}")).collect();
                    let bounded = if shown < len { " hex display bounded to 32 bytes" } else { "" };
                    lines.push(format!("property {name} {len} bytes {hex}{bounded}"));
                }
            }
            4 => {}
            9 => {
                saw_end = true;
                if detail {
                    lines.push("structure end".into());
                }
                break;
            }
            other => return Err(format!("devicetree token {other:#x} is not a v16 token. The tree was not returned.")),
        }
    }
    if !saw_end || depth != 0 {
        return Err("devicetree structure ended without a balanced end token. The tree was not returned.".into());
    }
    lines.push(format!("nodes {nodes}"));
    lines.push(format!("properties {properties}"));
    if !detail {
        lines.push("detail summary omits the inline node listing.".into());
    }
    if bytes.len() > total {
        lines.push(format!("trailing {} bytes were outside totalsize.", bytes.len() - total));
    }
    Ok(lines.join("\n"))
}

fn fdt_name(bytes: &[u8], off: usize, end: usize, nameoff: usize) -> String {
    let start = match off.checked_add(nameoff) {
        Some(start) if start < end && start < bytes.len() => start,
        _ => return "name outside the string block".into(),
    };
    let stop = bytes[start..end.min(bytes.len())].iter().position(|byte| *byte == 0).map(|n| start + n).unwrap_or(end.min(bytes.len()));
    display_bytes(&bytes[start..stop])
}

struct BeamView {
    collection: String,
    names: Vec<String>,
    indices: Vec<u64>,
    offset: u64,
    limit: u64,
    fields: Vec<String>,
}

fn beam_view(args: &Json) -> Result<Option<BeamView>> {
    let value = match args.get("view") {
        Err(_) | Ok(Null) => return Ok(None),
        Ok(Obj(map)) => map,
        Ok(_) => return Err("view must be an object".into()),
    };
    let kind = value.get("kind").and_then(|item| item.text().ok()).unwrap_or("");
    let collection = value.get("collection").and_then(|item| item.text().ok()).unwrap_or("");
    if kind != "beam" || !matches!(collection, "atoms" | "exports" | "imports" | "lambdas" | "chunks") {
        return Err("view requires kind beam and a collection of atoms, exports, imports, lambdas, or chunks".into());
    }
    let names = json_strings(value.get("names"))?;
    let indices = json_u64s(value.get("indices"))?;
    let offset = json_one_u64(value.get("offset"))?.unwrap_or(0);
    let limit = json_one_u64(value.get("limit"))?.unwrap_or(256);
    if limit == 0 {
        return Err("view limit must be at least 1".into());
    }
    let fields = json_strings(value.get("fields"))?;
    Ok(Some(BeamView { collection: collection.into(), names, indices, offset, limit, fields }))
}

fn json_strings(value: Option<&Json>) -> Result<Vec<String>> {
    match value {
        None | Some(Null) => Ok(Vec::new()),
        Some(Arr(items)) => items.iter().map(|item| item.text().map(|text| text.to_string())).collect(),
        Some(_) => Err("view list must be an array of text".into()),
    }
}

fn json_u64s(value: Option<&Json>) -> Result<Vec<u64>> {
    match value {
        None | Some(Null) => Ok(Vec::new()),
        Some(Arr(items)) => items.iter().map(|item| match item {
            Num(text) => text.parse::<u64>().map_err(|_| "view index must be an integer".to_string()),
            _ => Err("view index must be an integer".into()),
        }).collect(),
        Some(_) => Err("view indices must be an array of integers".into()),
    }
}

fn json_one_u64(value: Option<&Json>) -> Result<Option<u64>> {
    match value {
        None | Some(Null) => Ok(None),
        Some(Num(text)) => text.parse::<u64>().map(Some).map_err(|_| "view integer is invalid".to_string()),
        Some(_) => Err("view integer is invalid".into()),
    }
}

struct BeamChunk { index: usize, name: String, header_at: usize, size: usize, payload: usize, digest: String }

fn beam_from(bytes: &[u8], max_chunks: usize, max_atoms: usize, detail: bool, view: Option<&BeamView>) -> Result<String> {
    if bytes.len() < 12 || &bytes[..4] != b"FOR1" || &bytes[8..12] != b"BEAM" {
        return Err("Not a BEAM container.".into());
    }
    let declared = u32::from_be_bytes(bytes[4..8].try_into().unwrap()) as usize;
    let container_end = 8usize.checked_add(declared).ok_or("BEAM size overflows")?;
    if container_end < 12 || container_end > bytes.len() {
        return Err("BEAM container size does not fit the file. The container was not returned.".into());
    }
    let mut at = 12usize;
    let mut chunks = Vec::new();
    while at + 8 <= container_end {
        io_stop()?;
        if chunks.len() == max_chunks {
            return Err(format!("max_chunks {max_chunks} was exhausted before the BEAM container ended. The container was not returned."));
        }
        let name = display_bytes(&bytes[at..at + 4]);
        let size = u32::from_be_bytes(bytes[at + 4..at + 8].try_into().unwrap()) as usize;
        let payload = at + 8;
        let padded = size.checked_add(3).ok_or("BEAM chunk size overflows")? & !3;
        let next = payload.checked_add(padded).ok_or("BEAM chunk size overflows")?;
        if next > container_end {
            return Err(format!("BEAM chunk {name} does not fit the container. The container was not returned."));
        }
        let mut hasher = super::incremental_digest::Digest::new();
        hasher.update(&bytes[payload..payload + size]).map_err(|error| error.to_string())?;
        chunks.push(BeamChunk { index: chunks.len(), name, header_at: at, size, payload, digest: hasher.finish() });
        at = next;
    }
    if at != container_end {
        return Err("BEAM container has trailing bytes that are not a chunk. The container was not returned.".into());
    }
    let atoms = beam_atoms(bytes, &chunks, max_atoms)?;
    let exports = beam_exports(bytes, &chunks)?;
    let imports = beam_imports(bytes, &chunks)?;
    let lambdas = beam_lambdas(bytes, &chunks)?;
    let code = beam_code(bytes, &chunks);
    let mut lines = vec!["BEAM container. Bytecode was not executed.".to_string()];
    lines.push(format!("chunks {}", chunks.len()));
    lines.push(match &atoms { Some(rows) => format!("atoms {}", rows.len()), None => "atoms null".into() });
    lines.push(match &exports { Some(rows) => format!("exports {}", rows.len()), None => "exports null".into() });
    lines.push(match &imports { Some(rows) => format!("imports {}", rows.len()), None => "imports null".into() });
    lines.push(match &lambdas { Some(rows) => format!("lambdas {}", rows.len()), None => "lambdas null".into() });
    lines.push(code.unwrap_or_else(|| "code header null".into()));
    if detail {
        beam_rows(&mut lines, &chunks, atoms.as_deref(), exports.as_deref(), imports.as_deref(), lambdas.as_deref(), view);
    } else {
        lines.push("detail summary omits the inline listing.".into());
    }
    Ok(lines.join("\n"))
}

fn beam_chunk<'a>(chunks: &'a [BeamChunk], name: &str) -> Option<&'a BeamChunk> {
    chunks.iter().find(|chunk| chunk.name == name)
}

fn beam_atoms(bytes: &[u8], chunks: &[BeamChunk], max_atoms: usize) -> Result<Option<Vec<(u32, String)>>> {
    let chunk = beam_chunk(chunks, "AtU8").or_else(|| beam_chunk(chunks, "Atom"));
    let Some(chunk) = chunk else { return Ok(None) };
    if chunk.size < 4 {
        return Ok(None);
    }
    let count = u32::from_be_bytes(bytes[chunk.payload..chunk.payload + 4].try_into().unwrap()) as usize;
    if count > max_atoms {
        return Err(format!("max_atoms {max_atoms} was exhausted before the atom table ended. The container was not returned."));
    }
    let utf8 = chunk.name == "AtU8";
    let end = chunk.payload + chunk.size;
    let mut at = chunk.payload + 4;
    let mut atoms = Vec::new();
    for index in 0..count {
        if at >= end {
            return Err("atom table ended before its count. The container was not returned.".into());
        }
        let len = bytes[at] as usize;
        at += 1;
        let next = at.checked_add(len).ok_or("atom length overflows")?;
        if next > end {
            return Err("atom name does not fit its chunk. The container was not returned.".into());
        }
        let name = if utf8 { display_bytes(&bytes[at..next]) } else { bytes[at..next].iter().map(|byte| char::from(*byte)).collect() };
        atoms.push(((index + 1) as u32, name));
        at = next;
    }
    Ok(Some(atoms))
}

fn beam_table(bytes: &[u8], chunks: &[BeamChunk], name: &str, width: usize) -> Result<Option<Vec<Vec<u32>>>> {
    let Some(chunk) = beam_chunk(chunks, name) else { return Ok(None) };
    if chunk.size < 4 {
        return Ok(None);
    }
    let count = u32::from_be_bytes(bytes[chunk.payload..chunk.payload + 4].try_into().unwrap()) as usize;
    if count > 262_144 {
        return Err(format!("{name} count {count} exceeds the 262144 row budget. The container was not returned."));
    }
    let mut rows = Vec::new();
    let mut at = chunk.payload + 4;
    let end = chunk.payload + chunk.size;
    for _ in 0..count {
        if at.checked_add(width * 4).map(|next| next > end).unwrap_or(true) {
            return Err(format!("{name} ended before its count. The container was not returned."));
        }
        let mut row = Vec::with_capacity(width);
        for _ in 0..width {
            row.push(u32::from_be_bytes(bytes[at..at + 4].try_into().unwrap()));
            at += 4;
        }
        rows.push(row);
    }
    Ok(Some(rows))
}

fn beam_exports(bytes: &[u8], chunks: &[BeamChunk]) -> Result<Option<Vec<Vec<u32>>>> { beam_table(bytes, chunks, "ExpT", 3) }
fn beam_imports(bytes: &[u8], chunks: &[BeamChunk]) -> Result<Option<Vec<Vec<u32>>>> { beam_table(bytes, chunks, "ImpT", 3) }
fn beam_lambdas(bytes: &[u8], chunks: &[BeamChunk]) -> Result<Option<Vec<Vec<u32>>>> { beam_table(bytes, chunks, "FunT", 6) }

fn beam_code(bytes: &[u8], chunks: &[BeamChunk]) -> Option<String> {
    let chunk = beam_chunk(chunks, "Code")?;
    if chunk.size < 4 {
        return None;
    }
    let shown = chunk.size.min(16);
    let hex: String = bytes[chunk.payload..chunk.payload + shown].iter().map(|byte| format!("{byte:02x}")).collect();
    Some(format!("code header {shown} of {} bytes {hex}", chunk.size))
}

fn beam_rows(lines: &mut Vec<String>, chunks: &[BeamChunk], atoms: Option<&[(u32, String)]>, exports: Option<&[Vec<u32>]>, imports: Option<&[Vec<u32>]>, lambdas: Option<&[Vec<u32>]>, view: Option<&BeamView>) {
    let keep = |collection: &str, index: u64, name: &str| -> bool {
        let Some(view) = view else { return true };
        if view.collection != collection { return false }
        if !view.names.is_empty() && !view.names.iter().any(|item| item == name) { return false }
        if !view.indices.is_empty() && !view.indices.contains(&index) { return false }
        true
    };
    let mut shown = 0u64;
    let mut seen = 0u64;
    let page = |lines: &mut Vec<String>, seen: &mut u64, shown: &mut u64, text: String| {
        let take = view.map(|item| item.offset <= *seen && *shown < item.limit).unwrap_or(true);
        if take {
            lines.push(text);
            *shown += 1;
        }
        *seen += 1;
    };
    if view.is_none() || view.is_some_and(|item| item.collection == "chunks") {
        for chunk in chunks {
            if !keep("chunks", chunk.index as u64, &chunk.name) { continue }
            page(lines, &mut seen, &mut shown, format!("chunk {} {} bytes at {:#x} sha256 {}", chunk.name, chunk.size, chunk.header_at, chunk.digest));
        }
    }
    let atom_name = |index: u32| atoms.and_then(|rows| rows.iter().find(|row| row.0 == index)).map(|row| row.1.clone()).unwrap_or_else(|| index.to_string());
    if view.is_none() || view.is_some_and(|item| item.collection == "atoms") {
        if let Some(rows) = atoms {
            for (index, name) in rows {
                if !keep("atoms", *index as u64, name) { continue }
                page(lines, &mut seen, &mut shown, format!("atom {index} name {name}"));
            }
        }
    }
    if view.is_none() || view.is_some_and(|item| item.collection == "exports") {
        if let Some(rows) = exports {
            for (index, row) in rows.iter().enumerate() {
                let name = atom_name(row[0]);
                if !keep("exports", index as u64, &name) { continue }
                page(lines, &mut seen, &mut shown, format!("export {index} function {name} arity {} label {}", row[1], row[2]));
            }
        }
    }
    if view.is_none() || view.is_some_and(|item| item.collection == "imports") {
        if let Some(rows) = imports {
            for (index, row) in rows.iter().enumerate() {
                let name = atom_name(row[1]);
                if !keep("imports", index as u64, &name) { continue }
                page(lines, &mut seen, &mut shown, format!("import {index} module {} function {name} arity {}", atom_name(row[0]), row[2]));
            }
        }
    }
    if view.is_none() || view.is_some_and(|item| item.collection == "lambdas") {
        if let Some(rows) = lambdas {
            for (index, row) in rows.iter().enumerate() {
                let name = atom_name(row[0]);
                if !keep("lambdas", index as u64, &name) { continue }
                page(lines, &mut seen, &mut shown, format!("lambda {index} function {name} arity {} label {} index {} free_vars {} old_unique {}", row[1], row[2], row[3], row[4], row[5]));
            }
        }
    }
    if let Some(view) = view {
        if seen > view.offset.saturating_add(view.limit) {
            lines.push(format!("page offset {} limit {} returned {shown}. Further rows were parsed and were not included in this page.", view.offset, view.limit));
        }
    }
}

struct ContractView { kind: String, collection: String, methods: Vec<String>, limit: usize, offset: usize }
struct GqlField { owner: String, name: String, type_name: String, at: usize }
struct HttpOp { method: String, path: String, at: usize }
struct ContractDoc { graphql: bool, paths: Vec<String>, types: Vec<String>, fields: Vec<GqlField>, operations: Vec<HttpOp>, unresolved: Vec<String> }
struct Sel { alias: Option<String>, name: String, children: Vec<Sel>, spread: Option<String>, inline_on: Option<String> }
enum GqlOp { Operation { kind: String, name: String, fields: Vec<Sel> }, Fragment { name: String, on: String, fields: Vec<Sel> } }

fn contract_view(args: &Json) -> Result<Option<ContractView>> {
    match args.get("view") {
        Err(_) | Ok(Null) => Ok(None),
        Ok(Str(value)) => match value.as_str() {
            "paths" => Ok(Some(ContractView { kind: "api-contract".into(), collection: "paths".into(), methods: Vec::new(), limit: 4096, offset: 0 })),
            "types" => Ok(Some(ContractView { kind: "api-contract".into(), collection: "types".into(), methods: Vec::new(), limit: 4096, offset: 0 })),
            "operations" => Ok(Some(ContractView { kind: "api-contract".into(), collection: "operations".into(), methods: Vec::new(), limit: 4096, offset: 0 })),
            "summary" | "complete" => Ok(Some(ContractView { kind: "note".into(), collection: value.clone(), methods: Vec::new(), limit: 4096, offset: 0 })),
            other => Err(format!("view {other} is not supported")),
        },
        Ok(Obj(map)) => {
            let kind = map.get("kind").and_then(|item| item.text().ok()).unwrap_or("").to_string();
            let collection = map.get("collection").and_then(|item| item.text().ok()).unwrap_or("").to_string();
            if kind.is_empty() || collection.is_empty() {
                return Err("view requires kind and collection".into());
            }
            let methods = json_strings(map.get("methods"))?;
            let offset = json_one_u64(map.get("offset"))?.unwrap_or(0) as usize;
            let limit = json_one_u64(map.get("limit"))?.unwrap_or(20);
            if limit == 0 { return Err("view limit must be at least 1".into()); }
            Ok(Some(ContractView { kind, collection, methods, limit: limit as usize, offset }))
        }
        Ok(_) => Err("view must be an object or text".into()),
    }
}

fn join_names(names: &[String]) -> String {
    if names.is_empty() { "(none)".into() } else { names.join(", ") }
}

impl ContractDoc {
    fn push_type(&mut self, name: &str) -> Result<()> {
        if self.types.iter().any(|item| item == name) { return Ok(()); }
        if self.types.len() == 4096 { return Err("declared name count exceeds 4096".into()); }
        self.types.push(name.to_string());
        Ok(())
    }
    fn push_path(&mut self, name: &str) -> Result<()> {
        if self.paths.len() == 4096 { return Err("declared name count exceeds 4096".into()); }
        self.paths.push(name.to_string());
        Ok(())
    }
    fn summary(&self) -> String {
        let body = if self.graphql {
            format!("types {}", join_names(&self.types))
        } else if self.types.is_empty() {
            format!("paths {}", join_names(&self.paths))
        } else if self.paths.is_empty() {
            format!("types {}", join_names(&self.types))
        } else {
            format!("paths {}; types {}", join_names(&self.paths), join_names(&self.types))
        };
        let mut text = format!("API contract {body}. The API was not called.");
        if !self.unresolved.is_empty() {
            text.push_str("\nunresolved references ");
            text.push_str(&self.unresolved.join(", "));
        }
        text
    }
    fn graphql_fields(&self) -> String {
        if self.fields.is_empty() { return "graphql-sdl fields (none)".into(); }
        let mut lines = vec!["graphql-sdl fields".to_string()];
        for field in &self.fields {
            lines.push(format!("field {}.{} type {} at {}", field.owner, field.name, field.type_name, field.at));
        }
        lines.join("\n")
    }
    fn http_operations(&self, methods: Option<&[String]>, limit: usize) -> String {
        let mut lines = Vec::new();
        for op in &self.operations {
            if methods.is_some_and(|methods| !methods.iter().any(|item| item.eq_ignore_ascii_case(&op.method))) { continue; }
            lines.push(format!("operation {} {} at {}", op.method, op.path, op.at));
            if lines.len() == limit { break; }
        }
        if lines.is_empty() { "operations (none)".into() } else { lines.join("\n") }
    }
    fn render_view(&self, view: &ContractView) -> String {
        let mut rows = Vec::new();
        match (view.kind.as_str(), view.collection.as_str()) {
            ("graphql-contract", "references") => {
                for field in &self.fields {
                    rows.push(format!("reference {}.{} type {} at {}", field.owner, field.name, field.type_name, field.at));
                }
            }
            ("api-contract", "operations") => {
                let methods = if view.methods.is_empty() { None } else { Some(view.methods.as_slice()) };
                for line in self.http_operations(methods, usize::MAX).lines() {
                    if line != "operations (none)" { rows.push(line.to_string()); }
                }
            }
            ("api-contract", "paths") => rows.extend(self.paths.iter().map(|path| format!("path {path}"))),
            ("api-contract" | "graphql-contract", "types") => rows.extend(self.types.iter().map(|name| format!("type {name}"))),
            ("note", "summary" | "complete") => return format!("view {}", view.collection),
            _ => return format!("view kind {} collection {} does not apply to this document. No row was invented.", view.kind, view.collection),
        }
        let start = view.offset.min(rows.len());
        let end = start.saturating_add(view.limit).min(rows.len());
        let mut text = format!("view {} collection {}\n", view.kind, view.collection);
        if start == end {
            text.push_str("(none)");
        } else {
            text.push_str(&rows[start..end].join("\n"));
        }
        if end < rows.len() {
            text.push_str(&format!("\npage limit {} returned {}. Further declarations were parsed and were not included in this page.", view.limit, end - start));
        }
        text
    }
    fn has_field(&self, owner: &str, name: &str) -> bool {
        self.fields.iter().any(|field| field.owner == owner && field.name == name)
    }
    fn field_type<'a>(&'a self, owner: &str, name: &str) -> Option<&'a str> {
        self.fields.iter().find(|field| field.owner == owner && field.name == name).map(|field| field.type_name.as_str())
    }
    fn bind_sel(&self, sel: &Sel, parent: &str, owner: &str, lines: &mut Vec<String>) {
        if let Some(spread) = &sel.spread {
            lines.push(format!("spread {spread} owner {owner}"));
            return;
        }
        if let Some(on) = &sel.inline_on {
            lines.push(format!("inline fragment on {on} owner {owner}"));
            for child in &sel.children { self.bind_sel(child, on, owner, lines); }
            return;
        }
        let alias = sel.alias.as_ref().map(|alias| format!(" alias {alias}")).unwrap_or_default();
        if self.has_field(parent, &sel.name) {
            lines.push(format!("operation {owner}{alias} field {} binds to {parent}.{}", sel.name, sel.name));
            if let Some(ty) = self.field_type(parent, &sel.name) {
                let named = named_type(ty);
                for child in &sel.children { self.bind_sel(child, &named, owner, lines); }
            }
        } else {
            lines.push(format!("operation {owner}{alias} field {} unknown on {parent}", sel.name));
        }
    }
    fn bind_operations(&self, text: &str) -> Result<String> {
        let ops = parse_graphql_ops(text)?;
        let mut lines = vec!["operations document opened".to_string(), "fragments were not expanded and the operation was not executed".to_string()];
        for op in &ops {
            match op {
                GqlOp::Operation { kind, name, fields } => {
                    let parent = match kind.as_str() { "mutation" => "Mutation", "subscription" => "Subscription", _ => "Query" };
                    let owner = if name.is_empty() { kind.clone() } else { name.clone() };
                    if fields.is_empty() { lines.push(format!("operation {owner}")); }
                    for field in fields { self.bind_sel(field, parent, &owner, &mut lines); }
                }
                GqlOp::Fragment { name, on, fields } => {
                    lines.push(format!("fragment {name} on {on}"));
                    for field in fields { self.bind_sel(field, on, name, &mut lines); }
                }
            }
        }
        if !lines.iter().any(|line| line.contains(" unknown on ")) {
            lines.push("binding declared".into());
        }
        Ok(lines.join("\n"))
    }
}

fn named_type(text: &str) -> String {
    let mut name = String::new();
    let mut current = String::new();
    for c in text.chars() {
        if c.is_ascii_alphanumeric() || c == '_' { current.push(c); }
        else if !current.is_empty() { name = std::mem::take(&mut current); }
    }
    if !current.is_empty() { name = current; }
    name
}

fn contract_document(text: &str) -> Result<ContractDoc> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    if text.trim().is_empty() { return Err("empty document".into()); }
    if text.len() > 32 * 1024 * 1024 { return Err("document exceeds 33554432 byte bound".into()); }
    let start = text.trim_start();
    if start.starts_with('{') { parse_openapi(text) }
    else if start.starts_with('[') { Err("expected OpenAPI JSON object".into()) }
    else { parse_graphql_schema(text) }
}

struct Js<'a> { s: &'a str, i: usize }
impl<'a> Js<'a> {
    fn peek(&self) -> Option<char> { self.s[self.i..].chars().next() }
    fn eof(&self) -> bool { self.i >= self.s.len() }
    fn bump(&mut self) -> Result<char> {
        let c = self.peek().ok_or("unexpected end of JSON")?;
        self.i += c.len_utf8();
        Ok(c)
    }
    fn skip_ws(&mut self) -> Result<()> {
        while let Some(c) = self.peek() {
            if self.i & 4095 == 0 { io_stop()?; }
            if c == ' ' || c == '\t' || c == '\n' || c == '\r' { self.i += c.len_utf8(); } else { break; }
        }
        Ok(())
    }
    fn eat(&mut self, want: char) -> Result<()> {
        self.skip_ws()?;
        if self.peek() == Some(want) { self.bump()?; Ok(()) } else { Err(format!("expected {want}")) }
    }
    fn string(&mut self) -> Result<String> {
        self.skip_ws()?;
        if self.bump()? != '"' { return Err("expected JSON string".into()); }
        let mut out = String::new();
        loop {
            let c = self.peek().ok_or("unterminated JSON string")?;
            self.bump()?;
            if c == '"' { break; }
            if c == '\\' {
                let e = self.bump()?;
                match e {
                    '"' | '\\' | '/' => out.push(e),
                    'b' => out.push('\u{0008}'),
                    'f' => out.push('\u{000c}'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    'u' => {
                        let mut unit = 0u32;
                        for _ in 0..4 {
                            let h = self.bump()?;
                            unit = unit << 4 | h.to_digit(16).ok_or("invalid JSON hex escape")? ;
                        }
                        let ch = if (0xD800..=0xDBFF).contains(&unit) {
                            if self.peek() != Some('\\') { return Err("invalid unicode surrogate".into()); }
                            self.bump()?;
                            if self.bump()? != 'u' { return Err("invalid unicode surrogate".into()); }
                            let mut low = 0u32;
                            for _ in 0..4 { low = low << 4 | self.bump()?.to_digit(16).ok_or("invalid JSON hex escape")?; }
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err("invalid unicode surrogate".into());
                            }
                            char::from_u32(0x10000 + (((unit - 0xD800) << 10) | (low - 0xDC00))).ok_or("invalid unicode escape")?
                        } else { char::from_u32(unit).ok_or("invalid unicode escape")? };
                        out.push(ch);
                    }
                    _ => return Err("invalid JSON escape".into()),
                }
            } else if c < ' ' { return Err("unescaped control in JSON string".into()); }
            else { out.push(c); }
        }
        Ok(out)
    }
    fn literal(&mut self, text: &str) -> Result<()> {
        if self.s[self.i..].starts_with(text) { self.i += text.len(); Ok(()) } else { Err(format!("expected {text}")) }
    }
    fn number(&mut self) -> Result<()> {
        if self.peek() == Some('-') { self.bump()?; }
        if self.peek() == Some('0') { self.bump()?; }
        else if self.peek().is_some_and(|c| c.is_ascii_digit()) { while self.peek().is_some_and(|c| c.is_ascii_digit()) { self.bump()?; } }
        else { return Err("invalid JSON number".into()); }
        if self.peek() == Some('.') {
            self.bump()?;
            if !self.peek().is_some_and(|c| c.is_ascii_digit()) { return Err("invalid JSON number".into()); }
            while self.peek().is_some_and(|c| c.is_ascii_digit()) { self.bump()?; }
        }
        if matches!(self.peek(), Some('e') | Some('E')) {
            self.bump()?;
            if matches!(self.peek(), Some('+') | Some('-')) { self.bump()?; }
            if !self.peek().is_some_and(|c| c.is_ascii_digit()) { return Err("invalid JSON number".into()); }
            while self.peek().is_some_and(|c| c.is_ascii_digit()) { self.bump()?; }
        }
        Ok(())
    }
    fn skip_value(&mut self, depth: usize) -> Result<()> {
        if depth > 64 { return Err("JSON nesting exceeds 64".into()); }
        self.skip_ws()?;
        match self.peek() {
            Some('{') => self.skip_object(depth),
            Some('[') => self.skip_array(depth),
            Some('"') => { self.string()?; Ok(()) }
            Some('t') => self.literal("true"),
            Some('f') => self.literal("false"),
            Some('n') => self.literal("null"),
            Some('-') | Some('0'..='9') => self.number(),
            _ => Err("invalid JSON value".into()),
        }
    }
    fn skip_object(&mut self, depth: usize) -> Result<()> { walk_object(self, depth, |js, _, _| { js.skip_value(depth + 1)?; Ok(true) }) }
    fn skip_array(&mut self, depth: usize) -> Result<()> {
        self.eat('[')?;
        self.skip_ws()?;
        if self.peek() == Some(']') { self.bump()?; return Ok(()); }
        loop {
            self.skip_value(depth + 1)?;
            self.skip_ws()?;
            match self.peek() {
                Some(',') => { self.bump()?; }
                Some(']') => { self.bump()?; break; }
                _ => return Err("expected comma or end of array".into()),
            }
        }
        Ok(())
    }
}

fn walk_object(js: &mut Js<'_>, depth: usize, mut on_key: impl FnMut(&mut Js<'_>, &str, usize) -> Result<bool>) -> Result<()> {
    if depth > 64 { return Err("JSON nesting exceeds 64".into()); }
    js.eat('{')?;
    js.skip_ws()?;
    if js.peek() == Some('}') { js.bump()?; return Ok(()); }
    loop {
        if js.i & 4095 == 0 { io_stop()?; }
        let key_at = js.i;
        let key = js.string()?;
        js.skip_ws()?;
        js.eat(':')?;
        if !on_key(js, &key, key_at)? { js.skip_value(depth + 1)?; }
        js.skip_ws()?;
        match js.peek() {
            Some(',') => {
                js.bump()?;
                js.skip_ws()?;
                if js.peek() == Some('}') { js.bump()?; break; }
            }
            Some('}') => { js.bump()?; break; }
            _ => return Err("expected comma or end of object".into()),
        }
    }
    Ok(())
}

fn parse_openapi(text: &str) -> Result<ContractDoc> {
    let mut doc = ContractDoc { graphql: false, paths: Vec::new(), types: Vec::new(), fields: Vec::new(), operations: Vec::new(), unresolved: Vec::new() };
    let mut js = Js { s: text, i: 0 };
    walk_object(&mut js, 1, |js, key, _| {
        if key == "paths" { parse_paths(js, &mut doc)?; Ok(true) }
        else if key == "definitions" { parse_type_names(js, &mut doc)?; Ok(true) }
        else if key == "components" { parse_components(js, &mut doc)?; Ok(true) }
        else if key == "$ref" {
            js.skip_ws()?;
            if js.peek() == Some('"') { doc.unresolved.push(js.string()?); Ok(true) } else { Ok(false) }
        } else { Ok(false) }
    })?;
    js.skip_ws()?;
    if !js.eof() { return Err("trailing JSON".into()); }
    Ok(doc)
}

fn parse_type_names(js: &mut Js<'_>, doc: &mut ContractDoc) -> Result<()> {
    walk_object(js, 2, |js, key, _| { doc.push_type(key)?; js.skip_value(3)?; Ok(true) })
}

fn parse_components(js: &mut Js<'_>, doc: &mut ContractDoc) -> Result<()> {
    walk_object(js, 2, |js, key, _| if key == "schemas" { parse_type_names(js, doc)?; Ok(true) } else { Ok(false) })
}

fn parse_paths(js: &mut Js<'_>, doc: &mut ContractDoc) -> Result<()> {
    walk_object(js, 2, |js, path, _| {
        doc.push_path(path)?;
        js.skip_ws()?;
        if js.peek() != Some('{') { return Ok(false); }
        let path = path.to_string();
        walk_object(js, 3, |js, key, key_at| {
            let method = key.to_ascii_lowercase();
            if matches!(method.as_str(), "get" | "put" | "post" | "delete" | "options" | "head" | "patch" | "trace") {
                doc.operations.push(HttpOp { method: method.to_ascii_uppercase(), path: path.clone(), at: key_at });
            } else if key == "$ref" {
                js.skip_ws()?;
                if js.peek() == Some('"') {
                    let reference = js.string()?;
                    doc.unresolved.push(format!("{path} {reference}"));
                    return Ok(true);
                }
            }
            Ok(false)
        })?;
        Ok(true)
    })
}

struct Gql<'a> { s: &'a str, i: usize }
impl<'a> Gql<'a> {
    fn peek(&self) -> Option<char> { self.s[self.i..].chars().next() }
    fn eof(&self) -> bool { self.i >= self.s.len() }
    fn bump(&mut self) -> Result<()> { let c = self.peek().ok_or("unexpected end")?; self.i += c.len_utf8(); Ok(()) }
    fn skip_ws(&mut self) -> Result<()> {
        loop {
            if self.i & 4095 == 0 { io_stop()?; }
            let Some(c) = self.peek() else { return Ok(()) };
            if c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == ',' { self.i += c.len_utf8(); continue; }
            if c == '#' { while let Some(ch) = self.peek() { self.i += ch.len_utf8(); if ch == '\n' { break; } } continue; }
            return Ok(());
        }
    }
    fn peek_ident(&self) -> Option<&str> {
        let rest = &self.s[self.i..];
        let mut chars = rest.chars();
        let first = chars.next()?;
        if !(first.is_ascii_alphabetic() || first == '_') { return None; }
        let mut n = first.len_utf8();
        for c in chars { if c.is_ascii_alphanumeric() || c == '_' { n += c.len_utf8(); } else { break; } }
        Some(&rest[..n])
    }
    fn ident(&mut self) -> Result<String> {
        let name = self.peek_ident().ok_or("expected name")?.to_string();
        self.i += name.len();
        Ok(name)
    }
    fn skip_string(&mut self) -> Result<()> {
        let triple = self.s[self.i..].starts_with("\"\"\"");
        if triple { self.i += 3; } else if self.peek() == Some('"') { self.i += 1; } else { return Err("expected string".into()); }
        loop {
            if self.i >= self.s.len() { return Err("unterminated GraphQL string".into()); }
            if triple && self.s[self.i..].starts_with("\"\"\"") { self.i += 3; return Ok(()); }
            let c = self.peek().unwrap();
            if !triple && c == '"' { self.i += 1; return Ok(()); }
            if c == '\\' { self.i += 1; if let Some(n) = self.peek() { self.i += n.len_utf8(); } } else { self.i += c.len_utf8(); }
        }
    }
    fn skip_parens(&mut self) -> Result<()> {
        self.skip_ws()?;
        if self.peek() != Some('(') { return Ok(()); }
        let mut depth = 0usize;
        loop {
            self.skip_ws()?;
            let Some(c) = self.peek() else { return Err("unbalanced GraphQL arguments".into()) };
            if c == '"' { self.skip_string()?; continue; }
            self.bump()?;
            if c == '(' { depth += 1; if depth > 64 { return Err("GraphQL nesting exceeds 64".into()); } }
            if c == ')' { depth -= 1; if depth == 0 { return Ok(()); } }
        }
    }
    fn type_text(&mut self) -> Result<String> {
        let mut parts = String::new();
        loop {
            self.skip_ws()?;
            match self.peek() {
                Some('[') | Some(']') | Some('!') => { parts.push(self.peek().unwrap()); self.bump()?; }
                Some(c) if c.is_ascii_alphabetic() || c == '_' => parts.push_str(&self.ident()?),
                _ => break,
            }
        }
        if parts.is_empty() { return Err("expected a GraphQL type".into()); }
        Ok(parts)
    }
    fn selection(&mut self, depth: usize) -> Result<Vec<Sel>> {
        if depth > 64 { return Err("GraphQL nesting exceeds 64".into()); }
        self.skip_ws()?;
        if self.peek() != Some('{') { return Err("expected a selection set".into()); }
        self.bump()?;
        let mut fields = Vec::new();
        loop {
            self.skip_ws()?;
            if self.peek() == Some('}') { self.bump()?; break; }
            if self.s[self.i..].starts_with("...") {
                self.i += 3;
                self.skip_ws()?;
                if self.peek_ident() == Some("on") {
                    self.ident()?;
                    self.skip_ws()?;
                    let on = self.ident()?;
                    let children = self.selection(depth + 1)?;
                    fields.push(Sel { alias: None, name: String::new(), children, spread: None, inline_on: Some(on) });
                } else {
                    let name = self.ident()?;
                    fields.push(Sel { alias: None, name: String::new(), children: Vec::new(), spread: Some(name), inline_on: None });
                }
                continue;
            }
            let first_at = self.i;
            let first = self.ident()?;
            self.skip_ws()?;
            let (alias, name, at) = if self.peek() == Some(':') {
                self.bump()?;
                self.skip_ws()?;
                let at = self.i;
                (Some(first), self.ident()?, at)
            } else { (None, first, first_at) };
            self.skip_parens()?;
            self.skip_ws()?;
            while self.peek() == Some('@') { self.bump()?; self.skip_ws()?; let _ = self.ident()?; self.skip_parens()?; self.skip_ws()?; }
            let children = if self.peek() == Some('{') { self.selection(depth + 1)? } else { Vec::new() };
            let _ = at;
            fields.push(Sel { alias, name, children, spread: None, inline_on: None });
        }
        Ok(fields)
    }
}

fn gql_keyword(word: &str) -> bool {
    matches!(word, "type" | "interface" | "enum" | "union" | "input" | "scalar" | "schema" | "extend" | "query" | "mutation" | "subscription" | "fragment" | "directive")
}

fn parse_graphql_schema(text: &str) -> Result<ContractDoc> {
    let mut doc = ContractDoc { graphql: true, paths: Vec::new(), types: Vec::new(), fields: Vec::new(), operations: Vec::new(), unresolved: Vec::new() };
    let mut gql = Gql { s: text, i: 0 };
    let mut depth = 0usize;
    let mut current: Option<String> = None;
    loop {
        gql.skip_ws()?;
        if gql.eof() { break; }
        let Some(c) = gql.peek() else { break };
        if c == '"' { gql.skip_string()?; continue; }
        if c == '{' { depth += 1; if depth > 64 { return Err("GraphQL nesting exceeds 64".into()); } gql.bump()?; continue; }
        if c == '}' { if depth == 0 { return Err("unbalanced GraphQL delimiter".into()); } depth -= 1; if depth == 0 { current = None; } gql.bump()?; continue; }
        if c == '@' { gql.bump()?; gql.skip_ws()?; if gql.peek_ident().is_some() { let _ = gql.ident()?; } gql.skip_parens()?; continue; }
        if c.is_ascii_alphabetic() || c == '_' {
            let at = gql.i;
            let word = gql.ident()?;
            if depth == 0 {
                let mut keyword = word.clone();
                let mut extended = false;
                if keyword == "extend" {
                    gql.skip_ws()?;
                    if gql.peek_ident().is_some_and(|next| matches!(next, "type" | "interface" | "enum" | "union" | "input" | "scalar")) {
                        keyword = gql.ident()?;
                        extended = true;
                    } else { continue; }
                }
                if matches!(keyword.as_str(), "type" | "interface" | "input") {
                    gql.skip_ws()?;
                    let name = gql.ident()?;
                    if !extended && doc.types.iter().any(|item| item == &name) { return Err(format!("duplicate GraphQL type {name}")); }
                    doc.push_type(&name)?;
                    loop {
                        gql.skip_ws()?;
                        match gql.peek() {
                            Some('{') | None => break,
                            Some('&') => gql.bump()?,
                            Some(c) if c.is_ascii_alphabetic() || c == '_' => {
                                if gql.peek_ident().is_some_and(gql_keyword) { break; }
                                let _ = gql.ident()?;
                            }
                            _ => break,
                        }
                    }
                    current = Some(name);
                } else if matches!(keyword.as_str(), "enum" | "union" | "scalar") {
                    gql.skip_ws()?;
                    if gql.peek_ident().is_some() {
                        let name = gql.ident()?;
                        if !extended && doc.types.iter().any(|item| item == &name) { return Err(format!("duplicate GraphQL type {name}")); }
                        doc.push_type(&name)?;
                    }
                    current = None;
                }
            } else if depth == 1 {
                if let Some(owner) = current.clone() {
                    if doc.fields.len() == 4096 { return Err("declared name count exceeds 4096".into()); }
                    gql.skip_ws()?;
                    let (name, type_name) = if gql.peek() == Some(':') {
                        let saved = gql.i;
                        gql.bump()?;
                        gql.skip_ws()?;
                        let second = if gql.peek_ident().is_some() { gql.ident()? } else { String::new() };
                        gql.skip_ws()?;
                        if matches!(gql.peek(), Some('(') | Some(':') | Some('{')) {
                            gql.skip_parens()?;
                            gql.skip_ws()?;
                            if gql.peek() == Some(':') { gql.bump()?; }
                            (second, gql.type_text()?)
                        } else {
                            gql.i = saved;
                            gql.bump()?;
                            (word, gql.type_text()?)
                        }
                    } else {
                        gql.skip_parens()?;
                        gql.skip_ws()?;
                        if gql.peek() != Some(':') { continue; }
                        gql.bump()?;
                        (word, gql.type_text()?)
                    };
                    doc.fields.push(GqlField { owner, name, type_name, at });
                }
            }
            continue;
        }
        gql.bump()?;
    }
    if depth != 0 { return Err("unbalanced GraphQL delimiter".into()); }
    Ok(doc)
}

fn parse_graphql_ops(text: &str) -> Result<Vec<GqlOp>> {
    let mut gql = Gql { s: text, i: 0 };
    let mut ops = Vec::new();
    loop {
        gql.skip_ws()?;
        if gql.eof() { break; }
        if gql.peek() == Some('"') { gql.skip_string()?; continue; }
        let word = gql.ident()?;
        match word.as_str() {
            "query" | "mutation" | "subscription" => {
                gql.skip_ws()?;
                let name = if gql.peek_ident().is_some() { gql.ident()? } else { String::new() };
                gql.skip_parens()?;
                gql.skip_ws()?;
                while gql.peek() == Some('@') { gql.bump()?; gql.skip_ws()?; if gql.peek_ident().is_some() { let _ = gql.ident()?; } gql.skip_parens()?; gql.skip_ws()?; }
                let fields = gql.selection(1)?;
                ops.push(GqlOp::Operation { kind: word, name, fields });
            }
            "fragment" => {
                gql.skip_ws()?;
                let name = gql.ident()?;
                gql.skip_ws()?;
                if gql.peek_ident() == Some("on") { gql.ident()?; }
                gql.skip_ws()?;
                let on = gql.ident()?;
                let fields = gql.selection(1)?;
                ops.push(GqlOp::Fragment { name, on, fields });
            }
            other => return Err(format!("unrecognized operations keyword {other}")),
        }
    }
    Ok(ops)
}

#[derive(Clone, Copy)]
struct Order { little: bool }
impl Order {
    fn u16(&self, bytes: &[u8], at: usize) -> Option<u16> {
        let raw = bytes.get(at..at.checked_add(2)?)?;
        Some(if self.little { u16::from_le_bytes([raw[0], raw[1]]) } else { u16::from_be_bytes([raw[0], raw[1]]) })
    }
    fn u32(&self, bytes: &[u8], at: usize) -> Option<u32> {
        let raw = bytes.get(at..at.checked_add(4)?)?;
        let raw: [u8; 4] = raw.try_into().ok()?;
        Some(if self.little { u32::from_le_bytes(raw) } else { u32::from_be_bytes(raw) })
    }
    fn u64(&self, bytes: &[u8], at: usize) -> Option<u64> {
        let raw = bytes.get(at..at.checked_add(8)?)?;
        let raw: [u8; 8] = raw.try_into().ok()?;
        Some(if self.little { u64::from_le_bytes(raw) } else { u64::from_be_bytes(raw) })
    }
}
struct Sec { file_base: Option<u64>, data: Vec<u8> }
struct DwarfImage { order: Order, info: Option<Sec>, abbrev: Option<Sec>, strs: Option<Sec>, line_str: Option<Sec>, str_off: Option<Sec>, unread: Vec<String> }

fn arch_name_machine(kind: &str, machine: u16) -> &'static str {
    let _ = kind;
    match machine { 3 | 0x14c => "x86", 62 | 0x8664 => "x86_64", 40 | 0x1c0 | 0x1c4 => "arm", 183 | 0xaa64 => "arm64", _ => "other" }
}

fn require_arch(actual: &str, architecture: Option<&str>) -> Result<()> {
    if let Some(arch) = architecture {
        if actual != arch { return Err(format!("architecture {arch} does not match the image")); }
    }
    Ok(())
}

fn uleb(data: &[u8], at: &mut usize) -> Option<u64> {
    let mut value = 0u64;
    let mut shift = 0u32;
    for _ in 0..10 {
        let byte = *data.get(*at)?;
        *at += 1;
        if shift >= 64 { return None; }
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 { return Some(value); }
        shift += 7;
    }
    None
}

fn sleb(data: &[u8], at: &mut usize) -> Option<i64> {
    let mut value = 0i64;
    let mut shift = 0u32;
    let mut byte = 0u8;
    for _ in 0..10 {
        byte = *data.get(*at)?;
        *at += 1;
        value |= i64::from(byte & 0x7f) << shift;
        shift += 7;
        if byte & 0x80 == 0 { break; }
        if shift >= 64 { return None; }
    }
    if shift < 64 && byte & 0x40 != 0 { value |= !0i64 << shift; }
    Some(value)
}

fn c_text(bytes: &[u8], at: usize) -> String {
    let Some(rest) = bytes.get(at..) else { return "absent".into() };
    let end = rest.iter().position(|byte| *byte == 0).unwrap_or(rest.len().min(4096));
    display_bytes(&rest[..end])
}

fn fixed_name(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|byte| *byte == 0).unwrap_or(bytes.len());
    display_bytes(&bytes[..end])
}

fn debug_key(name: &str) -> Option<&'static str> {
    match name {
        ".debug_i" | "__debug_info" | ".debug_info" | ".zdebug_info" => Some(".debug_info"),
        ".debug_a" | "__debug_abbrev" | ".debug_abbrev" | ".zdebug_abbrev" => Some(".debug_abbrev"),
        "__debug_str" | ".debug_str" | ".zdebug_str" => Some(".debug_str"),
        ".debug_l" | "__debug_line_str" | ".debug_line_str" | ".zdebug_line_str" => Some(".debug_line_str"),
        "__debug_str_offsets" | ".debug_str_offsets" | ".zdebug_str_offsets" => Some(".debug_str_offsets"),
        _ => None,
    }
}

fn store_debug(image: &mut DwarfImage, key: &str, section: Sec) {
    let slot = match key {
        ".debug_info" => &mut image.info,
        ".debug_abbrev" => &mut image.abbrev,
        ".debug_str" => &mut image.strs,
        ".debug_line_str" => &mut image.line_str,
        ".debug_str_offsets" => &mut image.str_off,
        _ => return,
    };
    if slot.is_none() { *slot = Some(section); }
}

fn inflate_section(raw: &[u8], file_off: usize, wide: bool, order: &Order, budget: usize) -> (Option<Sec>, Option<String>) {
    let gnu = raw.starts_with(b"ZLIB") && raw.len() >= 12;
    let (kind, uncompressed, header) = if gnu {
        (1u32, u64::from_be_bytes(raw[4..12].try_into().unwrap()) as usize, 12usize)
    } else if wide {
        if raw.len() < 24 { return (None, Some("compressed section header was not read".into())); }
        (order.u32(raw, 0).unwrap_or(0), order.u64(raw, 8).unwrap_or(0) as usize, 24)
    } else if raw.len() >= 12 {
        (order.u32(raw, 0).unwrap_or(0), order.u32(raw, 4).unwrap_or(0) as usize, 12)
    } else {
        return (None, Some("compressed section header was not read".into()));
    };
    if kind != 1 { return (None, Some("compressed section uses an unread compression type".into())); }
    if uncompressed > budget || uncompressed > 64 * 1024 * 1024 {
        return (None, Some("compressed section is larger than the read budget".into()));
    }
    let payload = &raw[header.min(raw.len())..];
    let work = uncompressed.saturating_mul(64).saturating_add(payload.len().saturating_mul(16)).saturating_add(8192);
    match super::png_inflate::decode_zlib_exact(&[payload], uncompressed, work) {
        Ok(data) => (Some(Sec { file_base: None, data }), None),
        Err(_) => {
            let mut raw_work = work;
            match super::png_inflate::decode_raw_bounded(payload, uncompressed, &mut raw_work) {
                Ok((data, _)) if data.len() == uncompressed => (Some(Sec { file_base: None, data }), None),
                _ => {
                    let _ = file_off;
                    (None, Some("compressed section was not inflated".into()))
                }
            }
        }
    }
}

fn adopt_section(image: &mut DwarfImage, key: &str, file: &[u8], file_off: usize, size: usize, compressed: bool, wide: bool, order: &Order, budget: usize) {
    let Some(end) = file_off.checked_add(size) else {
        image.unread.push(format!("{key} offset overflows"));
        return;
    };
    if end > file.len() {
        image.unread.push(format!("{key} was declared outside the captured bytes"));
        return;
    }
    let raw = &file[file_off..end];
    if compressed || raw.starts_with(b"ZLIB") {
        let (section, reason) = inflate_section(raw, file_off, wide, order, budget);
        if let Some(section) = section { store_debug(image, key, section); }
        if let Some(reason) = reason { image.unread.push(format!("{key} {reason}")); }
    } else {
        store_debug(image, key, Sec { file_base: Some(file_off as u64), data: raw.to_vec() });
    }
}

fn load_elf(bytes: &[u8], architecture: Option<&str>, budget: usize) -> Result<DwarfImage> {
    if bytes.len() < 52 || &bytes[..4] != b"\x7fELF" { return Err("Not an ELF, Mach-O, or PE image.".into()); }
    let class = bytes[4];
    let data = bytes[5];
    if !matches!(class, 1 | 2) || !matches!(data, 1 | 2) {
        return Err("ELF class or endian is outside the 32-bit and 64-bit layouts. Debug sections were not read.".into());
    }
    let wide = class == 2;
    if wide && bytes.len() < 64 { return Err("ELF header is truncated. Debug sections were not read.".into()); }
    let order = Order { little: data == 1 };
    let machine = order.u16(bytes, 18).unwrap_or(0);
    require_arch(arch_name_machine("elf", machine), architecture)?;
    let mut image = DwarfImage { order: Order { little: order.little }, info: None, abbrev: None, strs: None, line_str: None, str_off: None, unread: Vec::new() };
    let (shoff, shentsize, shnum, shstrndx) = if wide {
        (order.u64(bytes, 40).unwrap_or(0) as usize, order.u16(bytes, 58).unwrap_or(0) as usize, order.u16(bytes, 60).unwrap_or(0) as usize, order.u16(bytes, 62).unwrap_or(0) as usize)
    } else {
        (order.u32(bytes, 32).unwrap_or(0) as usize, order.u16(bytes, 46).unwrap_or(0) as usize, order.u16(bytes, 48).unwrap_or(0) as usize, order.u16(bytes, 50).unwrap_or(0) as usize)
    };
    let min_ent = if wide { 64 } else { 40 };
    if shnum == 0 || shentsize < min_ent || shstrndx >= shnum {
        return Ok(image);
    }
    let Some(table) = shnum.checked_mul(shentsize).and_then(|span| shoff.checked_add(span)) else {
        image.unread.push("ELF section headers overflow".into());
        return Ok(image);
    };
    if table > bytes.len() {
        image.unread.push("ELF section headers were declared outside the captured bytes".into());
        return Ok(image);
    }
    let str_hdr = shoff + shstrndx * shentsize;
    let (str_off, str_size) = if wide {
        (order.u64(bytes, str_hdr + 24).unwrap_or(0) as usize, order.u64(bytes, str_hdr + 32).unwrap_or(0) as usize)
    } else {
        (order.u32(bytes, str_hdr + 16).unwrap_or(0) as usize, order.u32(bytes, str_hdr + 20).unwrap_or(0) as usize)
    };
    let strings = bytes.get(str_off..str_off.saturating_add(str_size).min(bytes.len())).unwrap_or(&[]);
    for index in 0..shnum {
        io_stop()?;
        let hdr = shoff + index * shentsize;
        let name_off = order.u32(bytes, hdr).unwrap_or(0) as usize;
        let name = c_text(strings, name_off);
        let Some(key) = debug_key(&name) else { continue };
        let flags = if wide { order.u64(bytes, hdr + 8).unwrap_or(0) } else { order.u32(bytes, hdr + 8).unwrap_or(0) as u64 };
        let (off, size) = if wide {
            (order.u64(bytes, hdr + 24).unwrap_or(0) as usize, order.u64(bytes, hdr + 32).unwrap_or(0) as usize)
        } else {
            (order.u32(bytes, hdr + 16).unwrap_or(0) as usize, order.u32(bytes, hdr + 20).unwrap_or(0) as usize)
        };
        adopt_section(&mut image, key, bytes, off, size, flags & 0x800 != 0, wide, &order, budget);
    }
    Ok(image)
}

fn pe_offset(bytes: &[u8]) -> Option<usize> {
    if bytes.len() < 0x40 || &bytes[..2] != b"MZ" { return None; }
    let lfanew = u32::from_le_bytes(bytes.get(0x3c..0x40)?.try_into().ok()?) as usize;
    let pe = bytes.get(lfanew..lfanew.checked_add(24)?)?;
    (&pe[..4] == b"PE\0\0").then_some(lfanew)
}

fn load_pe(bytes: &[u8], architecture: Option<&str>, budget: usize) -> Result<DwarfImage> {
    let lfanew = pe_offset(bytes).ok_or("Not an ELF, Mach-O, or PE image.")?;
    let pe = &bytes[lfanew..];
    let machine = u16::from_le_bytes([pe[4], pe[5]]);
    require_arch(arch_name_machine("pe", machine), architecture)?;
    let sections = u16::from_le_bytes([pe[6], pe[7]]) as usize;
    let optional = u16::from_le_bytes([pe[20], pe[21]]) as usize;
    let sym_ptr = u32::from_le_bytes(pe.get(12..16).ok_or("PE header is truncated")?.try_into().unwrap()) as usize;
    let sym_count = u32::from_le_bytes(pe.get(16..20).ok_or("PE header is truncated")?.try_into().unwrap()) as usize;
    let string_table = sym_ptr.saturating_mul(0).saturating_add(sym_ptr).saturating_add(sym_count.saturating_mul(18));
    let order = Order { little: true };
    let mut image = DwarfImage { order, info: None, abbrev: None, strs: None, line_str: None, str_off: None, unread: Vec::new() };
    let sect_at = lfanew.checked_add(24).and_then(|at| at.checked_add(optional)).ok_or("PE section table offset overflows")?;
    for index in 0..sections.min(96) {
        io_stop()?;
        let at = sect_at.checked_add(index.checked_mul(40).ok_or("PE section table overflows")?).ok_or("PE section table overflows")?;
        let Some(raw) = bytes.get(at..at + 40) else {
            image.unread.push("PE section table was declared outside the captured bytes".into());
            break;
        };
        let name = pe_section_name(bytes, &raw[..8], string_table);
        let Some(key) = debug_key(&name) else { continue };
        let size = u32::from_le_bytes(raw[16..20].try_into().unwrap()) as usize;
        let off = u32::from_le_bytes(raw[20..24].try_into().unwrap()) as usize;
        let order = Order { little: true };
        adopt_section(&mut image, key, bytes, off, size, false, true, &order, budget);
    }
    Ok(image)
}

fn pe_section_name(bytes: &[u8], raw: &[u8], string_table: usize) -> String {
    if raw.first() == Some(&b'/') {
        if let Ok(text) = std::str::from_utf8(&raw[1..]) {
            if let Ok(off) = text.trim_end_matches('\0').trim().parse::<usize>() {
                return c_text(bytes, string_table.saturating_add(off));
            }
        }
    }
    fixed_name(raw)
}

fn macho_kind(bytes: &[u8]) -> Option<(bool, bool)> {
    if bytes.len() < 28 { return None; }
    match u32::from_be_bytes(bytes[0..4].try_into().ok()?) {
        0xFEEDFACE => Some((false, false)),
        0xFEEDFACF => Some((false, true)),
        0xCEFAEDFE => Some((true, false)),
        0xCFFAEDFE => Some((true, true)),
        _ => None,
    }
}

fn fat_header(bytes: &[u8]) -> Option<bool> {
    if bytes.len() < 8 { return None; }
    match u32::from_be_bytes(bytes[0..4].try_into().ok()?) {
        0xCAFEBABE => Some(false),
        0xCAFEBABF => Some(true),
        _ => None,
    }
}

fn fat_plausible(bytes: &[u8], arch64: bool) -> bool {
    let Some(nfat) = bytes.get(4..8).and_then(|raw| raw.try_into().ok()).map(u32::from_be_bytes) else { return false };
    let nfat = nfat as usize;
    if nfat == 0 || nfat > 64 { return false; }
    let step = if arch64 { 32 } else { 20 };
    if 8usize.saturating_add(nfat.saturating_mul(step)) > bytes.len() { return false; }
    (0..nfat).any(|index| {
        let at = 8 + index * step;
        let offset = if arch64 {
            bytes.get(at + 8..at + 16).and_then(|raw| raw.try_into().ok()).map(u64::from_be_bytes).unwrap_or(0)
        } else {
            bytes.get(at + 8..at + 12).and_then(|raw| raw.try_into().ok()).map(u32::from_be_bytes).unwrap_or(0) as u64
        } as usize;
        bytes.get(offset..).and_then(macho_kind).is_some()
    })
}

fn mach_arch(cputype: u32, subtype: u32) -> &'static str {
    let sub = subtype & 0x00ff_ffff;
    match cputype {
        7 => "x86",
        0x0100_0007 => "x86_64",
        12 => "arm",
        0x0100_000c if (sub & 0xff) == 2 => "arm64e",
        0x0100_000c => "arm64",
        _ => "other",
    }
}

fn load_macho(bytes: &[u8], architecture: Option<&str>, budget: usize) -> Result<DwarfImage> {
    if let Some(arch64) = fat_header(bytes) {
        if fat_plausible(bytes, arch64) {
            let Some(architecture) = architecture else { return Err("Universal Mach-O requires architecture.".into()); };
            let nfat = u32::from_be_bytes(bytes[4..8].try_into().unwrap()) as usize;
            let step = if arch64 { 32 } else { 20 };
            for index in 0..nfat {
                let at = 8 + index * step;
                let cputype = u32::from_be_bytes(bytes[at..at + 4].try_into().unwrap());
                let subtype = u32::from_be_bytes(bytes[at + 4..at + 8].try_into().unwrap());
                if mach_arch(cputype, subtype) != architecture { continue; }
                let (offset, size) = if arch64 {
                    (u64::from_be_bytes(bytes[at + 8..at + 16].try_into().unwrap()), u64::from_be_bytes(bytes[at + 16..at + 24].try_into().unwrap()))
                } else {
                    (u32::from_be_bytes(bytes[at + 8..at + 12].try_into().unwrap()) as u64, u32::from_be_bytes(bytes[at + 12..at + 16].try_into().unwrap()) as u64)
                };
                let start = usize::try_from(offset).map_err(|_| "Mach-O slice offset overflows".to_string())?;
                let len = usize::try_from(size).map_err(|_| "Mach-O slice size overflows".to_string())?;
                let end = start.checked_add(len).ok_or("Mach-O slice offset overflows")?;
                if end > bytes.len() { return Err("Universal Mach-O slice does not fit the file.".into()); }
                return load_thin(&bytes[start..end], offset, Some(architecture), budget);
            }
            return Err(format!("architecture {architecture} does not match the image"));
        }
    }
    load_thin(bytes, 0, architecture, budget)
}

fn load_thin(bytes: &[u8], delta: u64, architecture: Option<&str>, budget: usize) -> Result<DwarfImage> {
    let (little, wide) = macho_kind(bytes).ok_or("Not an ELF, Mach-O, or PE image.")?;
    let order = Order { little };
    let cputype = order.u32(bytes, 4).unwrap_or(0);
    let subtype = order.u32(bytes, 8).unwrap_or(0);
    require_arch(mach_arch(cputype, subtype), architecture)?;
    let ncmds = order.u32(bytes, 16).unwrap_or(0) as usize;
    let sizeofcmds = order.u32(bytes, 20).unwrap_or(0) as usize;
    let header: usize = if wide { 32 } else { 28 };
    let mut image = DwarfImage { order: Order { little }, info: None, abbrev: None, strs: None, line_str: None, str_off: None, unread: Vec::new() };
    let Some(end) = header.checked_add(sizeofcmds) else {
        image.unread.push("Mach-O load commands overflow".into());
        return Ok(image);
    };
    if end > bytes.len() {
        image.unread.push("Mach-O load commands were declared outside the captured bytes".into());
        return Ok(image);
    }
    let mut cursor = header;
    for _ in 0..ncmds.min(4096) {
        io_stop()?;
        if cursor + 8 > end { break; }
        let cmd = order.u32(bytes, cursor).unwrap_or(0);
        let cmdsize = order.u32(bytes, cursor + 4).unwrap_or(0) as usize;
        if cmdsize < 8 || cursor.checked_add(cmdsize).map(|next| next > end).unwrap_or(true) {
            image.unread.push("Mach-O load command does not fit".into());
            break;
        }
        let segment = (cmd == 0x19 && wide) || (cmd == 1 && !wide);
        if segment {
            let nsects_at = cursor + if wide { 64 } else { 48 };
            let sect_size = if wide { 80 } else { 68 };
            let body = cursor + if wide { 72 } else { 56 };
            if let Some(nsects) = order.u32(bytes, nsects_at) {
                for index in 0..nsects as usize {
                    let sect = body.saturating_add(index.saturating_mul(sect_size));
                    if sect.saturating_add(sect_size) > cursor + cmdsize { break; }
                    let name = fixed_name(&bytes[sect..sect + 16]);
                    let Some(key) = debug_key(&name) else { continue };
                    let (size, offset) = if wide {
                        (order.u64(bytes, sect + 40).unwrap_or(0) as usize, order.u32(bytes, sect + 48).unwrap_or(0) as usize)
                    } else {
                        (order.u32(bytes, sect + 36).unwrap_or(0) as usize, order.u32(bytes, sect + 40).unwrap_or(0) as usize)
                    };
                    let file_off = (delta as usize).saturating_add(offset);
                    let host = if delta == 0 { bytes } else {
                        // `bytes` is the slice; offsets inside it are already slice-relative.
                        adopt_section(&mut image, key, bytes, offset, size, false, wide, &order, budget);
                        continue;
                    };
                    let _ = host;
                    let _ = file_off;
                    adopt_section(&mut image, key, bytes, offset, size, false, wide, &order, budget);
                }
            }
        }
        cursor += cmdsize;
    }
    // File offsets reported for a fat slice must include the slice delta. Rebase stored bases.
    if delta != 0 {
        for section in [&mut image.info, &mut image.abbrev, &mut image.strs, &mut image.line_str, &mut image.str_off] {
            if let Some(section) = section.as_mut() {
                if let Some(base) = section.file_base.as_mut() { *base = base.saturating_add(delta); }
            }
        }
    }
    Ok(image)
}

struct UnitHead { start: usize, end: usize, version: u16, address_size: usize, abbrev_off: u64, die_at: usize, dwarf64: bool, offset_size: usize }

fn read_off(data: &[u8], at: usize, size: usize, order: &Order) -> Option<u64> {
    if size == 8 { order.u64(data, at) } else { order.u32(data, at).map(|value| value as u64) }
}

fn frame_unit(data: &[u8], at: usize, order: &Order) -> Option<UnitHead> {
    let first = order.u32(data, at)?;
    let (unit_length, dwarf64, length_size) = if first < 0xffff_fff0 {
        (first as u64, false, 4usize)
    } else if first == 0xffff_ffff {
        (order.u64(data, at + 4)?, true, 12)
    } else { return None };
    let total = (length_size as u64).checked_add(unit_length)?;
    let end = at.checked_add(usize::try_from(total).ok()?)?;
    if end > data.len() { return None; }
    let mut cursor = at + length_size;
    let version = order.u16(data, cursor)?;
    cursor += 2;
    if !(2..=5).contains(&version) { return None; }
    let offset_size = if dwarf64 { 8 } else { 4 };
    let (address_size, abbrev_off) = if version >= 5 {
        let unit_type = *data.get(cursor)?;
        cursor += 1;
        let address_size = *data.get(cursor)? as usize;
        cursor += 1;
        let abbrev = read_off(data, cursor, offset_size, order)?;
        cursor += offset_size;
        if matches!(unit_type, 0x04 | 0x05) { cursor = cursor.checked_add(8)?; }
        if matches!(unit_type, 0x02 | 0x06) { cursor = cursor.checked_add(8 + offset_size)?; }
        (address_size, abbrev)
    } else {
        let abbrev = read_off(data, cursor, offset_size, order)?;
        cursor += offset_size;
        let address_size = *data.get(cursor)? as usize;
        cursor += 1;
        (address_size, abbrev)
    };
    if cursor > end || !matches!(address_size, 1 | 2 | 4 | 8) { return None; }
    Some(UnitHead { start: at, end, version, address_size, abbrev_off, die_at: cursor, dwarf64, offset_size })
}

struct AbbrevAttr { attr: u64, form: u64, implicit: Option<i64> }

fn find_abbrev(data: &[u8], mut at: usize, wanted: u64) -> Option<Vec<AbbrevAttr>> {
    if at > data.len() { return None; }
    for _ in 0..4096 {
        let code = uleb(data, &mut at)?;
        if code == 0 { return None; }
        let _tag = uleb(data, &mut at)?;
        at = at.checked_add(1)?;
        let mut attrs = Vec::new();
        for _ in 0..256 {
            let attr = uleb(data, &mut at)?;
            let form = uleb(data, &mut at)?;
            if attr == 0 && form == 0 { break; }
            let implicit = if form == 0x21 { Some(sleb(data, &mut at)?) } else { None };
            attrs.push(AbbrevAttr { attr, form, implicit });
        }
        if code == wanted { return Some(attrs); }
    }
    None
}

struct Taken { num: Option<u64>, text: Option<String> }

fn take_form(data: &[u8], at: &mut usize, form: u64, order: &Order, address: usize, off_size: usize, image: &DwarfImage, depth: usize) -> Option<Taken> {
    if depth > 4 { return None; }
    let mut num_at = |width: usize| -> Option<u64> {
        let value = read_off(data, *at, width, order)?;
        *at += width;
        Some(value)
    };
    match form {
        0x01 => { *at = at.checked_add(address)?; Some(Taken { num: None, text: None }) }
        0x03 | 0x04 | 0x05 | 0x06 | 0x07 | 0x0a | 0x0b | 0x11 | 0x12 | 0x13 | 0x14 | 0x20 | 0x1e => {
            let width = match form { 0x0b | 0x0a | 0x11 => 1, 0x03 | 0x05 | 0x12 => 2, 0x04 | 0x06 | 0x13 => 4, 0x07 | 0x14 | 0x20 => 8, 0x1e => 16, _ => off_size };
            if form == 0x0a || form == 0x03 || form == 0x04 {
                let len = match form { 0x0a => { let n = *data.get(*at)? as usize; *at += 1; n } 0x03 => { let n = order.u16(data, *at)? as usize; *at += 2; n } _ => { let n = order.u32(data, *at)? as usize; *at += 4; n } };
                *at = at.checked_add(len)?;
                Some(Taken { num: None, text: None })
            } else {
                let num = if width <= 8 { num_at(width) } else { *at = at.checked_add(width)?; None };
                Some(Taken { num, text: None })
            }
        }
        0x08 => {
            let start = *at;
            let end = data.get(*at..)?.iter().position(|byte| *byte == 0)?;
            let text = display_bytes(&data[start..start + end]);
            *at = start + end + 1;
            Some(Taken { num: None, text: Some(text) })
        }
        0x09 | 0x18 => { let len = usize::try_from(uleb(data, at)?).ok()?; *at = at.checked_add(len)?; Some(Taken { num: None, text: None }) }
        0x0c => { let num = *data.get(*at)? as u64; *at += 1; Some(Taken { num: Some(num), text: None }) }
        0x0d => { let num = sleb(data, at)?; Some(Taken { num: Some(num as u64), text: None }) }
        0x0f | 0x15 | 0x1a | 0x1b | 0x22 | 0x23 => {
            let num = uleb(data, at)?;
            let text = if form == 0x1a { resolve_strx(image, num, off_size == 8) } else { None };
            Some(Taken { num: Some(num), text })
        }
        0x0e | 0x1f | 0x17 | 0x10 => {
            let width = if form == 0x10 && false { address } else { off_size };
            let num = num_at(width)?;
            let text = if form == 0x0e { image.strs.as_ref().and_then(|sec| sec.data.get(num as usize..)).map(|rest| c_text(rest, 0)) }
                else if form == 0x1f { image.line_str.as_ref().and_then(|sec| sec.data.get(num as usize..)).map(|rest| c_text(rest, 0)) }
                else { None };
            Some(Taken { num: Some(num), text })
        }
        0x16 => { let next = uleb(data, at)?; take_form(data, at, next, order, address, off_size, image, depth + 1) }
        0x19 => Some(Taken { num: Some(1), text: None }),
        0x21 => Some(Taken { num: None, text: None }),
        0x25 | 0x29 => { let n = *data.get(*at)? as u64; *at += 1; Some(Taken { num: Some(n), text: resolve_strx(image, n, off_size == 8) }) }
        0x26 | 0x2a => { let n = order.u16(data, *at)? as u64; *at += 2; Some(Taken { num: Some(n), text: resolve_strx(image, n, off_size == 8) }) }
        0x27 | 0x2b => { *at += 2; let n = *data.get(*at)? as u64; *at += 1; Some(Taken { num: Some(n), text: resolve_strx(image, n, off_size == 8) }) }
        0x28 | 0x2c => { let n = order.u32(data, *at)? as u64; *at += 4; Some(Taken { num: Some(n), text: resolve_strx(image, n, off_size == 8) }) }
        _ => None,
    }
}

fn resolve_strx(image: &DwarfImage, index: u64, dwarf64: bool) -> Option<String> {
    let table = image.str_off.as_ref()?;
    let strs = image.strs.as_ref()?;
    let width = if dwarf64 { 8 } else { 4 };
    let mut base = 0usize;
    if table.data.len() >= 8 && image.order.u16(&table.data, 4) == Some(5) { base = if image.order.u32(&table.data, 0).unwrap_or(0) < 0xffff_fff0 { 8 } else { 16 }; }
    let at = base.checked_add(usize::try_from(index).ok()?.checked_mul(width)?)?;
    let off = read_off(&table.data, at, width, &image.order)? as usize;
    strs.data.get(off..).map(|rest| c_text(rest, 0))
}

fn sec_loc(sec: &Sec, inner: usize) -> String {
    match sec.file_base {
        Some(base) => format!("{:#x}", base + inner as u64),
        None => format!("inflated:{inner:#x}"),
    }
}

fn render_dwarf(image: &DwarfImage, offset: u64, limit: u64) -> String {
    if image.info.is_none() {
        let mut text = if image.unread.iter().any(|item| item.contains(".debug_info") || item.contains("section")) {
            "coverage partial. .debug_info was declared and was not fully read.\n".to_string()
        } else {
            "No .debug_info section was in this file. This does not establish that a separate debug file is absent.\n".to_string()
        };
        for reason in &image.unread { text.push_str(reason); text.push('\n'); }
        if text.starts_with("coverage partial") { mark_coverage_partial("declared debug section was not read"); }
        return text;
    }
    let mut text = String::new();
    let mut at = 0usize;
    let mut index = 0u64;
    let mut emitted = 0u64;
    let mut partial: Option<String> = None;
    while index <= 100_000 {
        if io_stop().is_err() { partial = Some("the request was cancelled while compile units were framed".into()); break; }
        let framed = {
            let info = image.info.as_ref().unwrap();
            if at >= info.data.len() { None } else { frame_unit(&info.data, at, &image.order).map(|header| (header, info.data.len())) }
        };
        let Some((header, info_len)) = framed else {
            let info_len = image.info.as_ref().map(|sec| sec.data.len()).unwrap_or(0);
            if at < info_len { partial = Some(format!("a compile unit at {at:#x} could not be framed")); }
            break;
        };
        let _ = info_len;
        if index >= offset && emitted < limit {
            text.push_str(&describe_unit(image, index, &header, &mut partial));
            text.push('\n');
            emitted += 1;
        }
        index += 1;
        at = header.end;
    }
    if emitted == 0 && partial.is_none() {
        text.push_str(&format!("offset {offset} is past {index} compile units. No unit was returned.\n"));
    } else if index > offset.saturating_add(emitted) {
        let later = index - offset - emitted;
        text.push_str(&format!("page offset {offset} limit {limit} returned {emitted} units. {later} later units were framed and were not included in this page.\n"));
    }
    for reason in &image.unread {
        partial.get_or_insert_with(|| reason.clone());
    }
    if let Some(reason) = partial {
        text.push_str(&format!("coverage partial. {reason}.\n"));
        mark_coverage_partial(&reason);
    }
    text
}

fn describe_unit(image: &DwarfImage, index: u64, header: &UnitHead, partial: &mut Option<String>) -> String {
    let info = image.info.as_ref().unwrap();
    let unit = info.data.get(header.die_at..header.end).unwrap_or(&[]).to_vec();
    // One owner formats a section-relative location: the record helper names
    // the file offset when the section came from the file, and marks an
    // inflated section as such.
    let start_at = sec_loc(info, header.start);
    let mut line = format!("unit {index} file_offset {start_at} version {} address_size {}", header.version, header.address_size);
    let mut name = None;
    let mut comp_dir = None;
    let mut producer = None;
    let mut language = None;
    let mut dwo = None;
    let mut name_at = None;
    let mut failed = false;
    let mut cursor = 0usize;
    let Some(code) = uleb(&unit, &mut cursor) else {
        partial.get_or_insert_with(|| format!("unit {index} abbreviation code was not framed"));
        line.push_str(" name absent");
        return line;
    };
    if code == 0 {
        line.push_str(" name absent null-entry");
        return line;
    }
    let abbrev = image.abbrev.as_ref().and_then(|sec| find_abbrev(&sec.data, usize::try_from(header.abbrev_off).unwrap_or(usize::MAX), code));
    let Some(attrs) = abbrev else {
        partial.get_or_insert_with(|| format!("unit {index} abbreviation {code} was not in .debug_abbrev"));
        line.push_str(" name absent");
        return line;
    };
    for attr in attrs {
        let place = sec_loc(info, header.die_at + cursor);
        let Some(taken) = take_form(&unit, &mut cursor, attr.form, &image.order, header.address_size, header.offset_size, image, 0) else {
            failed = true;
            break;
        };
        let shown = taken.text.or_else(|| taken.num.map(|num| num.to_string()));
        match attr.attr {
            0x03 => { name = shown.or(Some("unresolved".into())); name_at = Some(place); }
            0x1b => { comp_dir = shown.or(Some("unresolved".into())); }
            0x25 => { producer = shown.or(Some("unresolved".into())); }
            0x13 => { language = taken.num.or(attr.implicit.and_then(|value| u64::try_from(value).ok())); }
            0x76a1 | 0x2131 => { dwo = shown.or(Some("unresolved".into())); }
            _ => {}
        }
        if attr.form == 0x21 {
            if attr.attr == 0x13 { language = attr.implicit.and_then(|value| u64::try_from(value).ok()); }
        }
    }
    if failed { partial.get_or_insert_with(|| format!("unit {index} attributes were not fully framed")); }
    line.push_str(" name ");
    line.push_str(name.as_deref().unwrap_or("absent"));
    if let Some(at) = name_at { line.push_str(" at "); line.push_str(&at); }
    line.push_str(" comp_dir ");
    line.push_str(comp_dir.as_deref().unwrap_or("absent"));
    line.push_str(" producer ");
    line.push_str(producer.as_deref().unwrap_or("absent"));
    line.push_str(" language ");
    line.push_str(&language.map(|value| format!("{value}")).unwrap_or_else(|| "absent".into()));
    line.push_str(" dwo_name ");
    line.push_str(dwo.as_deref().unwrap_or("absent"));
    line
}

fn dwarf_units(bytes: &[u8], offset: u64, limit: u64, architecture: Option<&str>, budget: usize) -> Result<String> {
    if let Some(arch) = architecture {
        if !matches!(arch, "x86" | "x86_64" | "arm" | "arm64" | "arm64e") {
            return Err(format!("architecture {arch} is not supported"));
        }
    }
    let image = if bytes.starts_with(b"\x7fELF") {
        load_elf(bytes, architecture, budget)?
    } else if pe_offset(bytes).is_some() {
        load_pe(bytes, architecture, budget)?
    } else if macho_kind(bytes).is_some() || fat_header(bytes).is_some_and(|arch64| fat_plausible(bytes, arch64)) {
        load_macho(bytes, architecture, budget)?
    } else {
        return Err("Not an ELF, Mach-O, or PE image.".into());
    };
    Ok(render_dwarf(&image, offset, limit))
}

fn mapped_report(name: &str) -> Option<fn(&Json) -> Result<String>> {
    Some(match name {
        "inspect_api_contract" => api_contract,
        "inspect_apple_ips" => apple_crash,
        "inspect_binary_hardening" => hardening_report,
        "inspect_byte_entropy" => entropy_report,
        "inspect_devicetree" => device_tree_report,
        "inspect_dwarf_units" => dwarf_report,
        "inspect_elf_debug_link" => debug_link_report,
        "inspect_elf_dependencies" => dependency_report,
        "inspect_elf_notes" => elf_note_report,
        "inspect_il2cpp_metadata" => il2cpp_header,
        "inspect_macho" => mach_report,
        "inspect_maven_gradle_metadata" => package_metadata,
        "inspect_native_exports" => export_report,
        "inspect_nuget_nupkg" => nupkg_listing,
        "inspect_pe_certificates" => certificate_report,
        "inspect_pe_imports" => import_report,
        "inspect_pe_overlay" => pe_overlay_report,
        "inspect_pe_unwind_ranges" => pe_unwind_ranges_report,
        "inspect_macho_function_starts" => macho_function_starts_report,
        "inspect_esp_nvs" => esp_nvs_report,
        "inspect_pe_load_config" => load_config_report,
        "inspect_pe_resources" => resource_report,
        "inspect_python_pyc" => python_header,
        "inspect_rust_binary" => rust_audit,
        "inspect_sqlite_database" => database_report,
        "inspect_v8_code_cache" => code_cache,
        "inspect_wasm_artifact" => wasm_report,
        "analyze_cpp_classes" => library_signatures::rtti_classes::report,
        "match_library_signatures" => library_signatures::report,
        "emulate_function" => emulation::report,
        "emulate_until" => emulation::report_until,
        "solve_path_constraint" => crate::application::solve::report::report,
        "devirtualize_indirect_target" => crate::application::solve::devirt_report::report,
        "taint_trace_function" => emulation::taint_trace,
        "taint_trace_until" => emulation::taint_trace_until,
        "inspect_apple_dmg" => apple_dmg::report,
        "inspect_apple_hfs" => apple_hfs::report,
        "inspect_apple_img4" => apple_img4::report,
        "inspect_apple_ipsw" => apple_ipsw::report,
        "inspect_apple_kernelcache" => apple_kernelcache::report,
        "wss_exchange" => wss::report,
        "wake_on_lan" => wol::report,
        "inspect_uniffi_library" => inspect_uniffi_library::report,
        _ => return None,
    })
}

#[cfg(test)]
mod mapped_report_four_tools_evidence {
    use crate::{parse, Json};

    const OVERLAY_REPORT: &str = "PE overlay report. format pe32 architecture x86_64 machine 0x8664.\nsize_of_headers 512 image_end 512 file_size 512.\nsections declared 0 listed 0.\nsecurity_directory absent\npresent false.\nThe file ends at the image end; no overlay bytes follow.\nPackers are not identified, signatures are not verified, and section slack is not treated as overlay.";
    const UNWIND_REPORT: &str = "x64 PE exception directory absent. No .pdata RUNTIME_FUNCTION table is declared. Leaf functions have no entry, so this does not prove no function starts.";
    const MACHO_REPORT: &str = "Mach-O function starts. is64 true __TEXT vmaddr 0x0 vmsize 0x0.\nLC_FUNCTION_STARTS absent (observed absence).\nLC_DATA_IN_CODE absent (observed absence).\nfunction_starts page offset 0 limit 64 returned 0:\ndata_in_code page offset 0 limit 64 returned 0:\nlimitation LC_FUNCTION_STARTS has no __TEXT segment to anchor its deltas";
    const NVS_REPORT: &str = "ESP-IDF NVS partition. offset 0 bytes 4096 pages 1.\npage 0 state uninitialized seq 4294967295 version v2 header_crc n/a (uninitialized)\nnamespaces reconstructed 0:\nentries decoded 0:\nanomalies none.";

    fn pe_bytes() -> Vec<u8> {
        let mut bytes = vec![0u8; 0x200];
        bytes[0] = b'M';
        bytes[1] = b'Z';
        bytes[0x3c] = 0x40;
        bytes[0x40] = b'P';
        bytes[0x41] = b'E';
        bytes[0x44] = 0x64;
        bytes[0x45] = 0x86;
        bytes[0x54] = 96;
        bytes[0x58] = 0x0b;
        bytes[0x59] = 0x01;
        bytes[0x79] = 0x10;
        bytes[0x7d] = 0x02;
        bytes[0x95] = 0x02;
        bytes
    }

    fn macho_bytes() -> Vec<u8> {
        let mut bytes = vec![0u8; 32];
        bytes[0] = 0xcf;
        bytes[1] = 0xfa;
        bytes[2] = 0xed;
        bytes[3] = 0xfe;
        bytes
    }

    fn write_fixture(name: &str, bytes: &[u8]) -> String {
        let dir = crate::root_hygiene::test_fixture_root("rc-grok-26-repro");
        let path = dir.join(name);
        std::fs::write(&path, bytes).expect("write fixture");
        path.to_string_lossy().into_owned()
    }

    fn tool_result(tool: &str, path: &str) -> Json {
        let message = format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{{\"name\":\"{tool}\",\"arguments\":{{\"path\":\"{path}\"}}}}}}"
        );
        let root = std::path::Path::new(path)
            .parent()
            .unwrap_or_else(|| panic!("fixture path {path} has no directory"));
        let reply = crate::mcp_server::exchange(root, &message);
        let parsed = parse(&reply).unwrap_or_else(|error| panic!("{tool} reply did not parse ({error}): {reply}"));
        parsed.get("result").unwrap_or_else(|error| panic!("{tool} failed ({error}): {reply}")).clone()
    }

    fn assert_envelope(tool: &str, path: &str, report: &str) -> Json {
        let result = tool_result(tool, path);
        let evidence = result.get("structuredContent").unwrap_or_else(|error| panic!("{tool} has no structuredContent ({error}): {}", result.string()));
        let evidence_id = evidence.get("evidence_id").and_then(Json::text).unwrap_or_else(|_| panic!("{tool} evidence_id missing: {}", evidence.string()));
        assert!(evidence_id.starts_with("ev_") && evidence_id.len() == 67, "{tool} evidence_id {evidence_id}");
        assert_eq!(crate::evidence_bundle::evidence_id(evidence), evidence_id, "{tool} evidence_id does not match the record");
        let normalized = evidence.get("normalized_result").unwrap_or_else(|_| panic!("{tool} normalized_result missing"));
        assert_eq!(normalized.get("report").and_then(Json::text).unwrap_or(""), report, "{tool} report text changed");
        let blocks = result.get("content").and_then(Json::array).unwrap_or_else(|_| panic!("{tool} content missing"));
        let link = blocks.iter().find(|block| block.get("type").and_then(Json::text).ok() == Some("resource_link"))
            .unwrap_or_else(|| panic!("{tool} returned no resource_link: {}", result.string()));
        let uri = link.get("uri").and_then(Json::text).unwrap_or("");
        assert!(uri.contains(evidence_id), "{tool} resource_link {uri} does not address {evidence_id}");
        evidence.clone()
    }

    #[test]
    fn inspect_pe_overlay_returns_evidence_envelope() {
        let path = write_fixture("overlay.pe", &pe_bytes());
        assert_envelope("inspect_pe_overlay", &path, OVERLAY_REPORT);
    }

    #[test]
    fn inspect_pe_unwind_ranges_returns_evidence_envelope() {
        let path = write_fixture("unwind.pe", &pe_bytes());
        assert_envelope("inspect_pe_unwind_ranges", &path, UNWIND_REPORT);
    }

    #[test]
    fn inspect_macho_function_starts_returns_evidence_envelope() {
        let path = write_fixture("function-starts.macho", &macho_bytes());
        assert_envelope("inspect_macho_function_starts", &path, MACHO_REPORT);
    }

    #[test]
    fn inspect_esp_nvs_returns_evidence_envelope() {
        let path = write_fixture("nvs.bin", &vec![0xff; 4096]);
        assert_envelope("inspect_esp_nvs", &path, NVS_REPORT);
    }

    #[test]
    fn inspect_analysis_view_pages_pe_overlay_evidence() {
        let path = write_fixture("overlay-page.pe", &pe_bytes());
        let evidence = assert_envelope("inspect_pe_overlay", &path, OVERLAY_REPORT);
        let args = crate::obj(vec![
            ("source", crate::obj(vec![
                ("kind", crate::s("inline")),
                ("evidence", evidence),
            ])),
            ("view", crate::obj(vec![
                ("kind", crate::s("recorded-array")),
                ("path", Json::Arr(vec![crate::s("lines")])),
                ("offset", Json::Num("0".into())),
                ("limit", Json::Num("2".into())),
            ])),
        ]);
        let page = crate::procedures::call("inspect_analysis_view", &args)
            .unwrap_or_else(|error| panic!("inspect_analysis_view failed: {error}"));
        let normalized = page.get("normalized_result").unwrap_or_else(|_| panic!("page has no normalized_result: {}", page.string()));
        assert_eq!(normalized.get("kind").and_then(Json::text).unwrap_or(""), "recorded-array");
        assert_eq!(normalized.get("parent_operation").and_then(Json::text).unwrap_or(""), "inspect_pe_overlay");
        let rows = normalized.get("rows").and_then(Json::array).unwrap_or_else(|_| panic!("page has no rows: {}", normalized.string()));
        assert_eq!(rows.len(), 2, "overlay page did not return the requested two lines");
        let first = rows[0].text().unwrap_or("");
        assert!(OVERLAY_REPORT.starts_with(first), "paged row is not the overlay report: {first}");
    }

    fn sqlite_header_page(page_size: usize) -> Vec<u8> {
        let mut bytes = vec![0u8; page_size];
        bytes[0..16].copy_from_slice(b"SQLite format 3\0");
        let size_word: u16 = if page_size == 65536 { 1 } else { page_size as u16 };
        bytes[16..18].copy_from_slice(&size_word.to_be_bytes());
        bytes[100] = 0x0d;
        bytes[103..105].copy_from_slice(&0u16.to_be_bytes());
        bytes
    }

    fn sqlite_report_text(path: &str) -> String {
        let result = tool_result("inspect_sqlite_database", path);
        let structured = result.get("structuredContent").unwrap_or_else(|error| panic!("inspect_sqlite_database has no structuredContent ({error}): {}", result.string()));
        structured
            .get("report")
            .and_then(Json::text)
            .unwrap_or("")
            .to_owned()
    }

    #[test]
    fn inspect_sqlite_database_discloses_prefix_truncation_beyond_four_mebibytes() {
        let mut bytes = sqlite_header_page(4096);
        bytes.resize(5 * 1024 * 1024, 0);
        let path = write_fixture("rc-4mib-1-large.db", &bytes);
        let report = sqlite_report_text(&path);
        assert!(report.contains(&format!("SQLite length {}", bytes.len())), "the report must carry the full file length, not the prefix length: {report}");
        assert!(report.contains("The database is longer than the examined prefix, so the schema and table walk used the examined prefix, not the whole file."), "a database beyond the examined prefix must disclose truncation: {report}");
        assert!(report.contains("schema_rows 0 shown 0\n"), "the examined prefix must still be walked and reported: {report}");
    }

    #[test]
    fn inspect_sqlite_database_stays_silent_within_the_prefix() {
        let bytes = sqlite_header_page(4096);
        let path = write_fixture("rc-4mib-1-small.db", &bytes);
        let report = sqlite_report_text(&path);
        assert!(report.contains("SQLite length 4096"), "the report must carry the file length: {report}");
        assert!(!report.contains("longer than the examined prefix"), "a database inside the examined prefix must not disclose truncation: {report}");
        assert!(report.contains("schema_rows 0 shown 0\n"), "the complete database must still be walked and reported: {report}");
    }
}

#[cfg(test)]
mod prefix_truncation_absence_honesty {
    // RC-ELFNOTE-1 (GAP-7.3(a) residual): per-tool ELF/PE/Mach-O report text
    // must not claim absence when the 4 MiB OVERVIEW_PREFIX truncation cut the
    // data before it could be examined. A declared-but-beyond-prefix structure
    // reports as outside the examined prefix / not examined, matching the
    // sqlite precedent (RC-4MIB-1). Every fixture below is longer than the
    // examined prefix, so the captured bytes stop mid-declared-table and the
    // target structure is declared beyond the prefix, never examined. Each
    // test compiles against the base tree unchanged; on base the truncation-
    // fakeable absence claim fires and the red names that claim.
    use crate::{parse, Json};

    fn truncated_elf_bytes() -> Vec<u8> {
        // A 64-bit little-endian ELF over the 4 MiB prefix. The declared
        // section header table (100 entries of 64 bytes at 4194240) and the
        // declared program header table (100 entries of 56 bytes at 4194248)
        // both extend past the examined prefix. Only entry 0 of each table is
        // captured, and it is SHT_PROGBITS / PT_NULL; the SHT_NOTE (7),
        // SHT_DYNAMIC (6), SHT_DYNSYM (11), SHT_RELA (4) and PT_DYNAMIC (2)
        // entries all sit beyond the prefix, declared but never examined.
        let prefix = 4 * 1024 * 1024;
        let mut bytes = vec![0u8; prefix + 8192];
        bytes[0..4].copy_from_slice(b"\x7fELF");
        bytes[4] = 2;
        bytes[5] = 1;
        bytes[6] = 1;
        bytes[32..40].copy_from_slice(&4194248u64.to_le_bytes());
        bytes[40..48].copy_from_slice(&4194240u64.to_le_bytes());
        bytes[52..54].copy_from_slice(&64u16.to_le_bytes());
        bytes[54..56].copy_from_slice(&56u16.to_le_bytes());
        bytes[56..58].copy_from_slice(&100u16.to_le_bytes());
        bytes[58..60].copy_from_slice(&64u16.to_le_bytes());
        bytes[60..62].copy_from_slice(&100u16.to_le_bytes());
        bytes[62..64].copy_from_slice(&99u16.to_le_bytes());
        let shoff = 4194240usize;
        for (index, kind) in [(0usize, 1u32), (50, 7), (60, 6), (70, 11), (80, 4)] {
            let at = shoff + index * 64;
            bytes[at + 4..at + 8].copy_from_slice(&kind.to_le_bytes());
        }
        bytes
    }

    fn within_prefix_elf_bytes() -> Vec<u8> {
        // The control: a complete small ELF whose section header table (2
        // entries of 64 bytes at 512) is fully captured and declares no note
        // section, so the genuine declared-absence claim must still fire.
        let mut bytes = vec![0u8; 4096];
        bytes[0..4].copy_from_slice(b"\x7fELF");
        bytes[4] = 2;
        bytes[5] = 1;
        bytes[6] = 1;
        bytes[40..48].copy_from_slice(&512u64.to_le_bytes());
        bytes[58..60].copy_from_slice(&64u16.to_le_bytes());
        bytes[60..62].copy_from_slice(&2u16.to_le_bytes());
        bytes[62..64].copy_from_slice(&1u16.to_le_bytes());
        bytes[516..520].copy_from_slice(&1u32.to_le_bytes());
        bytes[580..584].copy_from_slice(&1u32.to_le_bytes());
        bytes
    }

    fn truncated_macho_bytes() -> Vec<u8> {
        // A thin 64-bit little-endian Mach-O whose single LC_SEGMENT_64
        // command (4195304 bytes at offset 32) continues past the 4 MiB
        // examined prefix, so no command past the header can be examined and
        // no captured-command absence is proven.
        let command: u32 = 4 * 1024 * 1024 + 1000;
        let mut bytes = vec![0u8; 32 + command as usize];
        // MH_MAGIC_64 stored as the file bytes CF FA ED FE, the same encoding
        // the neighbouring macho_bytes() fixture uses.
        bytes[0..4].copy_from_slice(&[0xcf, 0xfa, 0xed, 0xfe]);
        bytes[16..20].copy_from_slice(&1u32.to_le_bytes());
        bytes[20..24].copy_from_slice(&command.to_le_bytes());
        bytes[32..36].copy_from_slice(&0x19u32.to_le_bytes());
        bytes[36..40].copy_from_slice(&command.to_le_bytes());
        bytes
    }

    fn truncated_pe_bytes() -> Vec<u8> {
        // A PE image over the 4 MiB prefix declaring one .text section at
        // RVA 0x1000. The address queried below lands past every declared
        // region, so the region past the prefix was not examined.
        let prefix = 4 * 1024 * 1024;
        let mut bytes = vec![0u8; prefix + 8192];
        bytes[0] = b'M';
        bytes[1] = b'Z';
        bytes[0x3c] = 0x40;
        bytes[0x40] = b'P';
        bytes[0x41] = b'E';
        bytes[0x44..0x46].copy_from_slice(&0x8664u16.to_le_bytes());
        bytes[0x46..0x48].copy_from_slice(&1u16.to_le_bytes());
        bytes[0x54..0x56].copy_from_slice(&96u16.to_le_bytes());
        bytes[0x58..0x5a].copy_from_slice(&0x010bu16.to_le_bytes());
        let table = 0xb8;
        bytes[table..table + 8].copy_from_slice(b".text\0\0\0");
        bytes[table + 8..table + 12].copy_from_slice(&0x1000u32.to_le_bytes());
        bytes[table + 12..table + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        bytes[table + 16..table + 20].copy_from_slice(&0x1000u32.to_le_bytes());
        bytes[table + 20..table + 24].copy_from_slice(&0x1000u32.to_le_bytes());
        bytes[table + 36..table + 40].copy_from_slice(&0x60000020u32.to_le_bytes());
        bytes
    }

    fn write_fixture(name: &str, bytes: &[u8]) -> String {
        let dir = crate::root_hygiene::test_fixture_root("rc-grok-26-repro");
        let path = dir.join(name);
        std::fs::write(&path, bytes).expect("write fixture");
        path.to_string_lossy().into_owned()
    }

    // The stdio service reply text: the report on success, or the error the
    // tool returned on failure, so a base red names the absence claim itself.
    fn stdio_text(tool: &str, path: &str) -> String {
        let message = crate::obj(vec![("tool", crate::s(tool)), ("path", crate::s(path))]);
        let reply = super::respond(&message);
        if let Ok(text) = reply.get("text") {
            if let Ok(text) = text.text() {
                return text.to_owned();
            }
        }
        if let Ok(error) = reply.get("error") {
            if let Ok(error) = error.text() {
                return format!("[tool error] {error}");
            }
        }
        reply.string()
    }

    fn mapped_text(tool: &str, path: &str) -> String {
        let message = format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{{\"name\":\"{tool}\",\"arguments\":{{\"path\":\"{path}\"}}}}}}"
        );
        let root = std::path::Path::new(path)
            .parent()
            .unwrap_or_else(|| panic!("fixture path {path} has no directory"));
        let reply = crate::mcp_server::exchange(root, &message);
        let parsed = parse(&reply).unwrap_or_else(|error| panic!("{tool} reply did not parse ({error}): {reply}"));
        let result = parsed.get("result").unwrap_or_else(|error| panic!("{tool} failed ({error}): {reply}"));
        let structured = result.get("structuredContent").unwrap_or_else(|error| panic!("{tool} has no structuredContent ({error}): {}", result.string()));
        structured.get("report").and_then(Json::text).unwrap_or("").to_owned()
    }

    fn address_map_text(path: &str, address: u64) -> String {
        let args = crate::obj(vec![("path", crate::s(path)), ("address", Json::Num(address.to_string()))]);
        super::address_map(&args).unwrap_or_else(|error| panic!("address_map failed: {error}"))
    }

    #[test]
    fn elf_note_report_claims_not_examined_when_the_section_table_extends_past_the_prefix() {
        let path = write_fixture("rc-elfnote-1-truncated.elf", &truncated_elf_bytes());
        let report = mapped_text("inspect_elf_notes", &path);
        assert!(report.contains("The ELF section header table extends past the examined prefix, so the note section was not examined. It may be declared beyond the prefix."), "a note section declared beyond the prefix must be reported as not examined: {report}");
        assert!(!report.contains("No ELF note section was declared"), "the truncation-fakeable absence claim must not fire: {report}");
    }

    #[test]
    fn elf_needed_report_claims_not_examined_when_the_section_table_extends_past_the_prefix() {
        let path = write_fixture("rc-elfnote-1-truncated-needed.elf", &truncated_elf_bytes());
        let report = stdio_text("needed_report", &path);
        assert!(report.contains("The ELF section header table extends past the examined prefix, so the dynamic section was not examined. It may be declared beyond the prefix."), "a dynamic section declared beyond the prefix must be reported as not examined: {report}");
        assert!(!report.contains("No ELF dynamic section was declared"), "the truncation-fakeable absence claim must not fire: {report}");
    }

    #[test]
    fn elf_dynsym_report_claims_not_examined_when_the_section_table_extends_past_the_prefix() {
        let path = write_fixture("rc-elfnote-1-truncated-dynsym.elf", &truncated_elf_bytes());
        let report = stdio_text("dynsym_report", &path);
        assert!(report.contains("The ELF section header table extends past the examined prefix, so the dynamic symbol section was not examined. It may be declared beyond the prefix."), "a dynamic symbol section declared beyond the prefix must be reported as not examined: {report}");
        assert!(!report.contains("No ELF dynamic symbol section was declared"), "the truncation-fakeable absence claim must not fire: {report}");
    }

    #[test]
    fn elf_rela_report_claims_not_examined_when_the_section_table_extends_past_the_prefix() {
        let path = write_fixture("rc-elfnote-1-truncated-rela.elf", &truncated_elf_bytes());
        let report = stdio_text("rela_report", &path);
        assert!(report.contains("The ELF section header table extends past the examined prefix, so the RELA section was not examined. It may be declared beyond the prefix."), "a RELA section declared beyond the prefix must be reported as not examined: {report}");
        assert!(!report.contains("No RELA section was in the captured section headers"), "the truncation-fakeable absence claim must not fire: {report}");
    }

    #[test]
    fn elf_flags_report_claims_not_examined_when_the_program_header_table_extends_past_the_prefix() {
        let path = write_fixture("rc-elfnote-1-truncated-flags.elf", &truncated_elf_bytes());
        let report = stdio_text("flags_report", &path);
        assert!(report.contains("The ELF program header table extends past the examined prefix, so the dynamic program header was not examined. It may be declared beyond the prefix."), "a dynamic program header declared beyond the prefix must be reported as not examined: {report}");
        assert!(!report.contains("No dynamic program header was captured"), "the truncation-fakeable absence claim must not fire: {report}");
    }

    #[test]
    fn macho_segment_report_claims_not_examined_when_the_command_list_extends_past_the_prefix() {
        let path = write_fixture("rc-elfnote-1-truncated.macho", &truncated_macho_bytes());
        let report = stdio_text("segment_report", &path);
        assert!(report.contains("The Mach-O command list continues past the examined prefix, so the segment command was not examined."), "a segment command declared past the prefix must be reported as not examined: {report}");
        assert!(!report.contains("No Mach-O segment command was captured"), "the truncation-fakeable absence claim must not fire: {report}");
    }

    #[test]
    fn macho_function_starts_report_claims_not_examined_when_the_command_list_extends_past_the_prefix() {
        let path = write_fixture("rc-elfnote-1-truncated-fstarts.macho", &truncated_macho_bytes());
        let report = stdio_text("function_start_report", &path);
        assert!(report.contains("The Mach-O command list continues past the examined prefix, so the function-start command was not examined."), "a function-start command declared past the prefix must be reported as not examined: {report}");
        assert!(!report.contains("No Mach-O function-start command was captured"), "the truncation-fakeable absence claim must not fire: {report}");
    }

    #[test]
    fn address_map_qualifies_an_unmapped_address_as_not_examined_on_a_truncated_pe() {
        let path = write_fixture("rc-elfnote-1-truncated.pe", &truncated_pe_bytes());
        let report = address_map_text(&path, 0x500000);
        assert!(report.contains("address 0x500000 is not inside a mapped file range among the examined regions; a region declared past the prefix was not examined"), "an address past every examined region must carry the qualified claim: {report}");
        assert!(report.contains("A region past that prefix was not examined."), "the truncation disclosure must say not examined, not absent: {report}");
        assert!(!report.contains("is absent."), "the overclaimed absence sentence must not fire: {report}");
    }

    #[test]
    fn address_map_claims_not_examined_on_a_truncated_macho_command_list() {
        let path = write_fixture("rc-elfnote-1-truncated-map.macho", &truncated_macho_bytes());
        let report = address_map_text(&path, 0x1000);
        assert!(report.contains("address 0x1000 was not examined: the command list continues past the examined prefix"), "an address whose mapping walk stopped at the prefix must be reported as not examined: {report}");
        assert!(report.contains("A region past that prefix was not examined."), "the truncation disclosure must say not examined, not absent: {report}");
    }

    #[test]
    fn elf_note_report_still_claims_declared_absence_within_the_prefix() {
        let path = write_fixture("rc-elfnote-1-within-prefix.elf", &within_prefix_elf_bytes());
        let report = mapped_text("inspect_elf_notes", &path);
        assert!(report.contains("No ELF note section was declared. The note was not decoded."), "a complete within-prefix image with no declared note must still claim declared absence: {report}");
        assert!(!report.contains("extends past the examined prefix"), "the truncation disclosure must not fire inside the prefix: {report}");
    }
}

