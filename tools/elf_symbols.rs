//! Reads a linked native library and the platform C library stubs of the NDK,
//! and refuses a library that carries a symbol the platform does not provide.
//!
//! The check runs after the shared object is linked and is the second line of
//! defense: the link itself already refuses unresolved references, and this
//! reads the finished library. It reads the dependency entries and the version
//! tables with the NDK's own llvm-readelf and the dynamic symbols with the
//! NDK's own llvm-nm, so the permitted symbol set is the one the toolchain
//! that did the link actually used, taken from the NDK sysroot stubs of the
//! target ABI and API level. No list of symbol names is written out here.
//!
//! A library is refused when it
//!
//! * depends on a library outside the platform's own set (libc.so, libm.so,
//!   libdl.so, liblog.so), which covers libc.so.6, a ld-linux loader, a C++
//!   runtime and a compiler runtime alike;
//! * requires a symbol the platform C library does not provide at the API
//!   level the library was linked for;
//! * probes weakly for a symbol the platform C library does not provide at any
//!   API level;
//! * carries a symbol version from outside the platform's own namespace.
//!
//! Usage: elf_symbols --library PATH --abi ABI --api LEVEL --sysroot DIR
//!         --target TARGET [--allowed NAME]... [--tools DIR]
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

const DEFAULT_ALLOWED: [&str; 4] = ["libc.so", "libm.so", "libdl.so", "liblog.so"];
const FOREIGN_VERSION: &str = "GLIBC_";
const UNVERSIONED: &str = "";
const USAGE: &str = "usage: elf_symbols --library PATH --abi ABI --api LEVEL --sysroot DIR \
                     --target TARGET [--allowed NAME]... [--tools DIR]";

/// One dynamic symbol: its name without the version tag, and the tag when the
/// symbol carries one.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Symbol {
    base: String,
    version: Option<String>,
}

impl Symbol {
    fn parse(text: &str) -> Symbol {
        match text.split_once('@') {
            Some((base, version)) => {
                let version = version.trim_start_matches('@');
                let version = if version.is_empty() { None } else { Some(version.to_string()) };
                Symbol { base: base.to_string(), version }
            }
            None => Symbol { base: text.to_string(), version: None },
        }
    }

    fn text(&self) -> String {
        match &self.version {
            Some(version) => format!("{}@{}", self.base, version),
            None => self.base.clone(),
        }
    }

    fn is_foreign_version(&self) -> bool {
        self.version.as_deref().map(|version| version.starts_with(FOREIGN_VERSION)).unwrap_or(false)
    }
}

/// The exports of one stub library: every exported name and the versions it
/// is exported under.
type Exports = BTreeMap<String, BTreeSet<String>>;

fn is_address(text: &str) -> bool {
    !text.is_empty() && text.chars().all(|character| character.is_ascii_hexdigit())
}

/// The undefined dynamic symbols of a library, each with the kind the symbol
/// table gives it: a strong reference the loader must resolve, or a weak one
/// the loader may leave unresolved.
fn parse_undefined(output: &str) -> Vec<(char, Symbol)> {
    let mut symbols = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("no symbols") {
            continue;
        }
        let mut fields: Vec<&str> = trimmed.split_whitespace().collect();
        if fields.len() >= 3 && is_address(fields[0]) {
            fields.remove(0);
        }
        if fields.len() < 2 {
            continue;
        }
        let Some(kind) = fields[0].chars().next() else { continue };
        let name = fields[1..].join(" ");
        if name.is_empty() {
            continue;
        }
        symbols.push((kind, Symbol::parse(&name)));
    }
    symbols
}

/// The exported dynamic symbols of a stub library.
fn parse_exports(output: &str) -> Exports {
    let mut exports: Exports = BTreeMap::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("no symbols") {
            continue;
        }
        let mut fields: Vec<&str> = trimmed.split_whitespace().collect();
        if fields.len() >= 3 && is_address(fields[0]) {
            fields.remove(0);
        }
        if fields.len() < 2 {
            continue;
        }
        let kind = fields[0].chars().next().unwrap_or(' ');
        if kind == 'U' || kind == 'u' {
            continue;
        }
        let symbol = Symbol::parse(&fields[1..].join(" "));
        let version = symbol.version.clone().unwrap_or_else(|| UNVERSIONED.to_string());
        exports.entry(symbol.base).or_default().insert(version);
    }
    exports
}

/// The dependency entries of a library: the libraries the loader must find
/// before the library can be used.
fn parse_needed(output: &str) -> Vec<String> {
    let mut needed = Vec::new();
    for line in output.lines() {
        if !line.contains("(NEEDED)") {
            continue;
        }
        let Some(start) = line.find('[') else { continue };
        let Some(end) = line[start + 1..].find(']') else { continue };
        needed.push(line[start + 1..start + 1 + end].to_string());
    }
    needed
}

fn merge(target: &mut Exports, source: Exports) {
    for (name, versions) in source {
        target.entry(name).or_default().extend(versions);
    }
}

/// The stub library of one platform library, for one ABI and API level.
fn stub_path(sysroot: &Path, target: &str, api: u32, library: &str) -> PathBuf {
    sysroot.join("usr").join("lib").join(target).join(api.to_string()).join(library)
}

/// The API levels the sysroot carries stubs for, lowest first.
fn api_levels(sysroot: &Path, target: &str) -> Vec<u32> {
    let mut levels: Vec<u32> = Vec::new();
    let Ok(entries) = std::fs::read_dir(sysroot.join("usr").join("lib").join(target)) else { return levels };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if !name.is_empty() && name.chars().all(|character| character.is_ascii_digit()) {
            if let Ok(level) = name.parse::<u32>() {
                levels.push(level);
            }
        }
    }
    levels.sort_unstable();
    levels
}

fn tool_output(tool: &Path, arguments: &[&str]) -> Result<String, String> {
    let output = Command::new(tool)
        .args(arguments)
        .output()
        .map_err(|error| format!("{} cannot be run: {error}", tool.display()))?;
    if !output.status.success() {
        let message = String::from_utf8_lossy(&output.stderr);
        let message = message.trim();
        return Err(format!(
            "{} {} failed: {message}",
            tool.display(),
            arguments.join(" ")
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout).to_string())
}

struct Options {
    library: PathBuf,
    abi: String,
    api: u32,
    sysroot: PathBuf,
    target: String,
    allowed: Vec<String>,
    tools: Option<PathBuf>,
}

fn parse_options(arguments: &[String]) -> Result<Options, String> {
    let mut library: Option<PathBuf> = None;
    let mut abi: Option<String> = None;
    let mut api: Option<u32> = None;
    let mut sysroot: Option<PathBuf> = None;
    let mut target: Option<String> = None;
    let mut allowed: Vec<String> = Vec::new();
    let mut tools: Option<PathBuf> = None;
    let mut index = 0;
    while index < arguments.len() {
        let argument = arguments[index].as_str();
        let (name, inline) = match argument.split_once('=') {
            Some((name, value)) if name.starts_with("--") => (name, Some(value.to_string())),
            _ => (argument, None),
        };
        let mut value = || -> Result<String, String> {
            if let Some(inline) = inline.clone() {
                return Ok(inline);
            }
            index += 1;
            arguments
                .get(index)
                .cloned()
                .ok_or_else(|| format!("{name} needs a value"))
        };
        match name {
            "--library" => library = Some(PathBuf::from(value()?)),
            "--abi" => abi = Some(value()?),
            "--api" => {
                let raw = value()?;
                api = Some(raw.parse::<u32>().map_err(|_| format!("{raw} is not an API level"))?);
            }
            "--sysroot" => sysroot = Some(PathBuf::from(value()?)),
            "--target" => target = Some(value()?),
            "--tools" => tools = Some(PathBuf::from(value()?)),
            "--allowed" => allowed.push(value()?),
            _ => return Err(format!("unknown argument: {argument}")),
        }
        index += 1;
    }
    let library = library.ok_or("--library is required")?;
    let abi = abi.ok_or("--abi is required")?;
    let api = api.ok_or("--api is required")?;
    let sysroot = sysroot.ok_or("--sysroot is required")?;
    let target = target.ok_or("--target is required")?;
    if allowed.is_empty() {
        allowed = DEFAULT_ALLOWED.iter().map(|name| name.to_string()).collect();
    }
    Ok(Options { library, abi, api, sysroot, target, allowed, tools })
}

/// The directory the NDK keeps its own tools in, taken from the sysroot the
/// caller named: the sysroot sits next to the tools of the same toolchain.
fn derive_tools(sysroot: &Path) -> PathBuf {
    sysroot.parent().map(|prebuilt| prebuilt.join("bin")).unwrap_or_else(|| PathBuf::from("bin"))
}

/// The exports of the platform libraries a library depends on, at the API
/// level the library was linked for.
fn exports_at_level(
    options: &Options,
    nm: &Path,
    needed: &[String],
) -> Result<Exports, String> {
    let mut exports: Exports = BTreeMap::new();
    for library in needed {
        let stub = stub_path(&options.sysroot, &options.target, options.api, library);
        if !stub.is_file() {
            return Err(format!(
                "the stub library for {library} is absent from the sysroot at API level {}",
                options.api
            ));
        }
        let output = tool_output(nm, &["-D", "--defined-only", "--extern-only", &stub.to_string_lossy()])?;
        merge(&mut exports, parse_exports(&output));
    }
    Ok(exports)
}

/// The exports of the platform libraries at every API level the sysroot
/// carries: a weak reference may name a symbol a later release adds.
fn exports_at_any_level(options: &Options, nm: &Path, needed: &[String]) -> Result<Exports, String> {
    let mut exports: Exports = BTreeMap::new();
    for level in api_levels(&options.sysroot, &options.target) {
        for library in needed {
            let stub = stub_path(&options.sysroot, &options.target, level, library);
            if !stub.is_file() {
                continue;
            }
            let output = tool_output(nm, &["-D", "--defined-only", "--extern-only", &stub.to_string_lossy()])?;
            merge(&mut exports, parse_exports(&output));
        }
    }
    Ok(exports)
}

/// The refusals a library earns: every undefined symbol the platform does not
/// provide, and the count of the symbols it does provide.
fn evaluate(
    library: &str,
    abi: &str,
    api: u32,
    undefined: &[(char, Symbol)],
    permitted: &Exports,
    permitted_at_any_level: &Exports,
) -> (Vec<String>, usize, usize) {
    let mut refusals: Vec<String> = Vec::new();
    let mut strong = 0usize;
    let mut weak = 0usize;
    for (kind, symbol) in undefined {
        let is_weak = matches!(kind, 'w' | 'v');
        if symbol.is_foreign_version() {
            refusals.push(format!(
                "{library} for ABI {abi} requires the symbol {} at a {FOREIGN_VERSION} version, which is outside the platform's own symbol version namespace",
                symbol.text()
            ));
            continue;
        }
        if is_weak {
            weak += 1;
            if !permitted_at_any_level.contains_key(&symbol.base) {
                refusals.push(format!(
                    "{library} for ABI {abi} probes weakly for the symbol {}, which the platform C library does not provide at any API level",
                    symbol.text()
                ));
            }
            continue;
        }
        strong += 1;
        match permitted.get(&symbol.base) {
            None => {
                refusals.push(format!(
                    "{library} for ABI {abi} requires the symbol {}, which the platform C library does not provide at API level {api}",
                    symbol.text()
                ));
            }
            Some(exported) => {
                if let Some(version) = &symbol.version {
                    if !exported.contains(version) && !exported.contains(UNVERSIONED) {
                        refusals.push(format!(
                            "{library} for ABI {abi} requires the symbol {} at version {version}, which the platform C library does not provide at API level {api}",
                            symbol.text()
                        ));
                    }
                }
            }
        }
    }
    (refusals, strong, weak)
}

fn check(options: &Options) -> Result<String, String> {
    let tools = options
        .tools
        .clone()
        .unwrap_or_else(|| derive_tools(&options.sysroot));
    let readelf = tools.join("llvm-readelf");
    let nm = tools.join("llvm-nm");
    let library = options.library.display().to_string();
    let mut refusals: Vec<String> = Vec::new();

    let dynamic = tool_output(&readelf, &["-d", &library])?;
    let needed = parse_needed(&dynamic);
    for entry in &needed {
        if !options.allowed.iter().any(|allowed| allowed == entry) {
            refusals.push(format!(
                "{library} for ABI {} depends on {entry}, which is not one of the permitted platform libraries ({})",
                options.abi,
                options.allowed.join(", ")
            ));
        }
    }

    let versions = tool_output(&readelf, &["-V", &library])?;
    if versions.contains(FOREIGN_VERSION) {
        refusals.push(format!(
            "{library} for ABI {} carries a {FOREIGN_VERSION} symbol version, which is outside the platform's own symbol version namespace",
            options.abi
        ));
    }

    let undefined_output = tool_output(&nm, &["-D", "--undefined-only", &library])?;
    let undefined = parse_undefined(&undefined_output);

    let permitted = exports_at_level(options, &nm, &needed)?;
    let mut permitted_at_any_level: Option<Exports> = None;
    if undefined.iter().any(|(kind, _)| matches!(kind, 'w' | 'v')) {
        permitted_at_any_level = Some(exports_at_any_level(options, &nm, &needed)?);
    }
    let empty = Exports::new();
    let any_level = permitted_at_any_level.as_ref().unwrap_or(&empty);
    let (symbol_refusals, strong, weak) = evaluate(
        &library,
        &options.abi,
        options.api,
        &undefined,
        &permitted,
        any_level,
    );
    refusals.extend(symbol_refusals);

    if !refusals.is_empty() {
        return Err(refusals.join("\n"));
    }

    Ok(format!(
        "{library} for ABI {}: {} dependencies, {} required symbols and {} optional symbols, all provided by the platform C library at API level {}",
        options.abi,
        needed.len(),
        strong,
        weak,
        options.api
    ))
}

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let options = match parse_options(&arguments) {
        Ok(options) => options,
        Err(message) => {
            eprintln!("{message}");
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    match check(&options) {
        Ok(report) => {
            println!("{report}");
            ExitCode::SUCCESS
        }
        Err(message) => {
            eprintln!("elf symbols: {message}");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_symbol_without_a_version_carries_none() {
        assert_eq!(Symbol::parse("getrandom"), Symbol { base: "getrandom".to_string(), version: None });
    }

    #[test]
    fn a_versioned_symbol_keeps_its_version() {
        assert_eq!(
            Symbol::parse("__errno@LIBC"),
            Symbol { base: "__errno".to_string(), version: Some("LIBC".to_string()) }
        );
    }

    #[test]
    fn a_default_version_is_read_as_one_version() {
        assert_eq!(
            Symbol::parse("__errno@@LIBC"),
            Symbol { base: "__errno".to_string(), version: Some("LIBC".to_string()) }
        );
    }

    #[test]
    fn a_foreign_version_is_recognised() {
        assert!(Symbol::parse("__errno_location@GLIBC_2.2.5").is_foreign_version());
        assert!(!Symbol::parse("__errno@LIBC").is_foreign_version());
        assert!(!Symbol::parse("__errno_location").is_foreign_version());
    }

    #[test]
    fn the_dependency_entries_are_read_from_the_dynamic_section() {
        let output = "\
 0x0000000000000001 (NEEDED)       Shared library: [libdl.so]
 0x0000000000000001 (NEEDED)       Shared library: [libm.so]
 0x0000000000000001 (NEEDED)       Shared library: [liblog.so]
 0x0000000000000001 (NEEDED)       Shared library: [libc.so]
";
        assert_eq!(parse_needed(output), vec!["libdl.so", "libm.so", "liblog.so", "libc.so"]);
    }

    #[test]
    fn a_foreign_dependency_entry_is_read_as_it_is() {
        let output = " 0x0000000000000001 (NEEDED)       Shared library: [libc.so.6]\n";
        assert_eq!(parse_needed(output), vec!["libc.so.6"]);
    }

    #[test]
    fn an_undefined_symbol_without_a_version_is_read_as_strong() {
        let symbols = parse_undefined("                 U __errno_location\n");
        assert_eq!(symbols.len(), 1);
        assert_eq!(symbols[0].0, 'U');
        assert_eq!(symbols[0].1, Symbol { base: "__errno_location".to_string(), version: None });
    }

    #[test]
    fn a_weak_undefined_symbol_is_read_as_weak() {
        let symbols = parse_undefined("                 w copy_file_range\n");
        assert_eq!(symbols.len(), 1);
        assert_eq!(symbols[0].0, 'w');
        assert_eq!(symbols[0].1.base, "copy_file_range");
    }

    #[test]
    fn a_versioned_undefined_symbol_keeps_its_version() {
        let symbols = parse_undefined("                 U __errno@LIBC\n");
        assert_eq!(symbols[0].1, Symbol { base: "__errno".to_string(), version: Some("LIBC".to_string()) });
    }

    #[test]
    fn the_exports_of_a_stub_library_are_read_with_their_versions() {
        let output = "0000000000016c68 T gettid@@LIBC\n0000000000017b58 T splice@@LIBC\n0000000000017588 T pthread_gettid_np@@LIBC\n";
        let exports = parse_exports(output);
        assert!(exports.get("gettid").unwrap().contains("LIBC"));
        assert!(exports.get("splice").unwrap().contains("LIBC"));
        assert!(!exports.contains_key("__errno_location"));
    }

    #[test]
    fn an_unversioned_export_is_read_as_unversioned() {
        let exports = parse_exports("0000000000017908 T dlopen\n");
        assert!(exports.get("dlopen").unwrap().contains(UNVERSIONED));
    }

    fn exports_of(entries: &[(&str, &str)]) -> Exports {
        let mut exports: Exports = BTreeMap::new();
        for (name, version) in entries {
            exports
                .entry(name.to_string())
                .or_default()
                .insert(version.to_string());
        }
        exports
    }

    #[test]
    fn a_symbol_the_platform_provides_is_not_refused() {
        let permitted = exports_of(&[("__errno", "LIBC"), ("gettid", "LIBC")]);
        let undefined = vec![
            ('U', Symbol::parse("__errno@LIBC")),
            ('U', Symbol::parse("gettid@LIBC")),
        ];
        let (refusals, strong, weak) =
            evaluate("libclient.so", "arm64-v8a", 26, &undefined, &permitted, &Exports::new());
        assert!(refusals.is_empty());
        assert_eq!(strong, 2);
        assert_eq!(weak, 0);
    }

    #[test]
    fn a_symbol_the_platform_does_not_provide_is_refused_by_name() {
        let permitted = exports_of(&[("__errno", "LIBC")]);
        let undefined = vec![('U', Symbol::parse("__errno_location"))];
        let (refusals, strong, _) =
            evaluate("libclient.so", "arm64-v8a", 26, &undefined, &permitted, &Exports::new());
        assert_eq!(refusals.len(), 1);
        assert!(refusals[0].contains("__errno_location"));
        assert!(refusals[0].contains("arm64-v8a"));
        assert!(refusals[0].contains("libclient.so"));
        assert_eq!(strong, 1);
    }

    #[test]
    fn a_symbol_at_a_version_the_platform_does_not_provide_is_refused() {
        let permitted = exports_of(&[("__errno", "LIBC")]);
        let undefined = vec![('U', Symbol::parse("__errno@LIBC_2.2.5"))];
        let (refusals, _, _) =
            evaluate("libclient.so", "arm64-v8a", 26, &undefined, &permitted, &Exports::new());
        assert_eq!(refusals.len(), 1);
        assert!(refusals[0].contains("LIBC_2.2.5"));
    }

    #[test]
    fn a_weak_probe_for_a_symbol_a_later_release_adds_is_allowed() {
        let permitted = exports_of(&[]);
        let any_level = exports_of(&[("getrandom", "LIBC_P")]);
        let undefined = vec![('w', Symbol::parse("getrandom"))];
        let (refusals, strong, weak) =
            evaluate("libclient.so", "arm64-v8a", 26, &undefined, &permitted, &any_level);
        assert!(refusals.is_empty());
        assert_eq!(strong, 0);
        assert_eq!(weak, 1);
    }

    #[test]
    fn a_weak_probe_for_a_symbol_no_release_provides_is_refused() {
        let permitted = exports_of(&[]);
        let any_level = exports_of(&[("getrandom", "LIBC_P")]);
        let undefined = vec![('w', Symbol::parse("__errno_location"))];
        let (refusals, _, weak) =
            evaluate("libclient.so", "arm64-v8a", 26, &undefined, &permitted, &any_level);
        assert_eq!(refusals.len(), 1);
        assert!(refusals[0].contains("__errno_location"));
        assert_eq!(weak, 1);
    }

    #[test]
    fn every_refusal_is_reported_and_not_only_the_first() {
        let permitted = exports_of(&[("__errno", "LIBC")]);
        let undefined = vec![
            ('U', Symbol::parse("__errno_location")),
            ('U', Symbol::parse("__pthread_unwind")),
        ];
        let (refusals, _, _) =
            evaluate("libclient.so", "arm64-v8a", 26, &undefined, &permitted, &Exports::new());
        assert_eq!(refusals.len(), 2);
    }
}
