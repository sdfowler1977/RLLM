use super::project::{self, Project, ProjectKind};
use super::{engine, evidence_result, get, object, optional_text, reject_unknown, required_text, text};
use crate::Json;

pub fn decompile_item(args: &Json) -> Result<Json, String> {
    let fields = super::as_object(args)?;
    reject_unknown(fields, &["unit_path", "item_address", "item_kind"])?;
    let unit_path = optional_text(args, "unit_path")?.map(str::to_owned);
    if unit_path.as_ref().is_some_and(String::is_empty) { return Err("unit_path must contain at least one character".into()); }
    let item_address = required_text(args, "item_address")?;
    if item_address.is_empty() { return Err("item_address must contain at least one character".into()); }
    let item_kind = required_text(args, "item_kind")?;
    if !matches!(item_kind, "type" | "method") { return Err("item_kind must be type or method".into()); }
    let project = project::current()?;
    if project.kind == ProjectKind::Jdb2 {
        return Err(crate::evidence_bundle::admission::capability(
            "decompile_jeb_item",
            "rea-local-analysis",
            "JEB database items cannot be decompiled because serialized project units are not reconstructed by the local reader.",
            "jdb2_project_units_unavailable",
            Some(object(vec![("path", text(project.path))])),
        ));
    }
    if !project::unit_exists(&project, unit_path.as_deref()) {
        return Err(format!("Unit {} is not part of the opened project", unit_path.as_deref().unwrap_or("")));
    }
    let (body, mut limitations) = match project.kind {
        ProjectKind::Dex => decompile_dex(&project, item_address, item_kind)?,
        ProjectKind::Apk => decompile_apk(&project, item_address, item_kind)?,
        ProjectKind::Native => decompile_native(&project, item_address, item_kind)?,
        ProjectKind::Jdb2 => return Err("The JDB2 container is open, but its serialized units are not decoded yet".into()),
    };
    limitations.extend(project.limitations.clone());
    let normalized = object(vec![
        ("engine", engine(None)),
        ("unit_path", unit_path.clone().map(text).unwrap_or(Json::Null)),
        ("item_address", text(item_address)),
        ("item_kind", text(item_kind)),
        ("text", text(body.as_str())),
    ]);
    let raw = object(vec![
        ("success", Json::Bool(true)),
        ("path", text(project.path.as_str())),
        ("sha256", text(project.digest.as_str())),
        ("text", text(body)),
    ]);
    let parameters = object(vec![
        ("item_address", text(item_address)),
        ("item_kind", text(item_kind)),
        ("unit_path", unit_path.map(text).unwrap_or(Json::Null)),
    ]);
    Ok(evidence_result("decompile_jeb_item", parameters, raw, normalized, None, true, limitations))
}

pub fn decompile_selector(project: &Project, address: &str) -> Result<String, String> {
    match project.kind {
        ProjectKind::Dex => {
            let image = read_dex(project)?;
            let method = find_method(&image, address).ok_or_else(|| format!("Method {address} was not found in the DEX input"))?;
            let owner = image.classes.iter().find(|class| class.methods.iter().any(|item| std::ptr::eq(item, method))).ok_or("DEX method owner was not found")?;
            render_method(owner, method)
        }
        ProjectKind::Apk => {
            let (text, _) = decompile_apk(project, address, "method")?;
            Ok(text)
        }
        ProjectKind::Native => native_pseudocode(project, address),
        ProjectKind::Jdb2 => Err("The JDB2 container is open, but its serialized units are not decoded yet".into()),
    }
}

pub fn inventory(project: &Project) -> Result<Vec<(String, String)>, String> {
    match project.kind {
        ProjectKind::Dex => {
            let image = read_dex(project)?;
            let mut items = Vec::new();
            for class in &image.classes {
                for method in &class.methods {
                    if method.access & (0x100 | 0x400) == 0 && method.unavailable.is_none() {
                        items.push((format!("{}->{}{}", class.descriptor, method.name, method.descriptor), method.name.clone()));
                    }
                }
            }
            Ok(items)
        }
        ProjectKind::Apk => {
            let mut items = Vec::new();
            for unit in &project.units {
                let descriptor = super::required_text(unit, "unit_path")?;
                let class_name = crate::dex_model::dotted_from_descriptor(descriptor).unwrap_or_else(|| descriptor.to_owned());
                let reply = crate::apk::call("inspect_android_class", &object(vec![
                    ("path", text(project.path.as_str())), ("class_name", text(class_name)),
                ]))?;
                let class = get(&reply, "normalized_result");
                for method in get(class, "methods").array().map_err(|_| "Class inventory omitted its methods".to_string())? {
                    let name = super::required_text(method, "name")?;
                    let signature = super::required_text(method, "dex_descriptor")?;
                    if super::get(method, "is_constructor") == &Json::Bool(true) && signature.is_empty() { continue; }
                    if signature.is_empty() { continue; }
                    items.push((format!("{descriptor}->{name}{signature}"), name.to_owned()));
                }
            }
            Ok(items)
        }
        ProjectKind::Native => project.procedures.iter().map(|procedure| {
            let address = super::required_text(procedure, "address")?.to_owned();
            let address_number = native_address_number(&address);
            let pdb_name = address_number.and_then(|value| project.pdb_layout.as_ref()?.function_containing(value)).map(|function| function.name.as_str());
            let name = pdb_name.or_else(|| super::get(procedure, "value").text().ok()).or_else(|| super::get(procedure, "name").text().ok()).unwrap_or(&address).to_owned();
            Ok((address, name))
        }).collect(),
        ProjectKind::Jdb2 => Ok(Vec::new()),
    }
}

fn decompile_dex(project: &Project, address: &str, kind: &str) -> Result<(String, Vec<String>), String> {
    let image = read_dex(project)?;
    if kind == "type" {
        let class = find_class(&image, address).ok_or_else(|| format!("Type {address} was not found in the DEX input"))?;
        return render_class(class).map(|text| (text, Vec::new()));
    }
    let method = find_method(&image, address).ok_or_else(|| format!("Method {address} was not found in the DEX input"))?;
    let owner = image.classes.iter().find(|class| class.methods.iter().any(|item| std::ptr::eq(item, method))).ok_or("DEX method owner was not found")?;
    let limitations = vec!["DEX control flow is rendered from verified instruction facts; source-level structure and variable names are inferred.".into()];
    Ok((render_method(owner, method)?, limitations))
}

fn read_dex(project: &Project) -> Result<crate::dex_model::Image, String> {
    let bytes = std::fs::read(&project.path).map_err(|error| format!("Unable to read {}: {error}", project.path))?;
    if super::sha256_hex(&bytes) != project.digest { return Err("The target changed after the project was opened; open it again to analyze the new bytes.".into()); }
    crate::dex_model::parse(&project.name, &bytes)
}

fn find_class<'a>(image: &'a crate::dex_model::Image, address: &str) -> Option<&'a crate::dex_model::Class> {
    let normalized = normalize_class_address(address);
    image.classes.iter().find(|class| class.descriptor == normalized || class.dotted == address || class.descriptor == address)
}

fn find_method<'a>(image: &'a crate::dex_model::Image, address: &str) -> Option<&'a crate::dex_model::Method> {
    let (class_name, method_query, _) = parse_method_selector(address).ok()?;
    let owner = find_class(image, &class_name)?;
    let methods: Vec<_> = owner.methods.iter().filter(|method| method.name == method_query || method.signature == method_query || method.descriptor == method_query).collect();
    if methods.len() == 1 { return methods.first().copied(); }
    methods.into_iter().find(|method| address.contains(method.descriptor.as_str()))
}

fn parse_method_selector(address: &str) -> Result<(String, String, Option<String>), String> {
    let (owner, method) = if let Some((owner, method)) = address.split_once("->") {
        (owner.trim(), method.trim())
    } else if let Some((owner, method)) = address.rsplit_once('.') {
        (owner.trim(), method.trim())
    } else {
        return Err(format!("Method selector {address} must name its containing type and method"));
    };
    let owner = normalize_class_address(owner);
    if owner.is_empty() { return Err(format!("Method selector {address} has an empty owner")); }
    let desc = method.find('(').map(|at| method[at..].to_string());
    let name = method.split('(').next().unwrap_or(method).trim();
    let name = name.rsplit('.').next().unwrap_or(name).to_owned();
    if name.is_empty() { return Err(format!("Method selector {address} has an empty method name")); }
    Ok((owner, name, desc))
}

fn normalize_class_address(value: &str) -> String {
    if value.starts_with('L') && value.ends_with(';') { value.to_owned() }
    else if value.contains('/') { format!("L{};", value.trim_matches('/')) }
    else { crate::dex_model::descriptor_from_dotted(value) }
}

fn decompile_apk(project: &Project, address: &str, kind: &str) -> Result<(String, Vec<String>), String> {
    let path = object(vec![("path", text(project.path.as_str()))]);
    let (class_name, method_name, descriptor) = if kind == "type" {
        (crate::dex_model::dotted_from_descriptor(&normalize_class_address(address)).unwrap_or_else(|| address.to_owned()), None, None)
    } else {
        let (owner, method, descriptor) = parse_method_selector(address)?;
        (crate::dex_model::dotted_from_descriptor(&owner).unwrap_or(owner), Some(method), descriptor)
    };
    let mut class_args = match path { Json::Obj(fields) => fields, _ => unreachable!() };
    class_args.insert("class_name".into(), text(class_name.as_str()));
    let class_reply = crate::apk::call("inspect_android_class", &Json::Obj(class_args))?;
    let class = get(&class_reply, "normalized_result");
    if kind == "type" { return render_apk_class(project, class_name.as_str(), class).map(|body| (body, vec!["Method bodies use reconstructed pseudocode from the local DEX instruction stream.".into()])); }
    let (method_selector, text) = apk_method_from_inventory(project, &class_name, method_name.as_deref().unwrap_or(""), descriptor.as_deref(), class)?;
    Ok((format_method_wrapper(&method_selector, &text), vec!["DEX control flow and source names are inferred from encoded instructions.".into()]))
}

fn render_apk_class(project: &Project, class_name: &str, class: &Json) -> Result<String, String> {
    let methods = get(class, "methods").array().map_err(|_| "Class inspection returned no methods array".to_string())?;
    let fields = get(class, "fields").array().map_err(|_| "Class inspection returned no fields array".to_string())?;
    let mut out = format!("class {class_name} {{\n");
    for field in fields {
        let name = super::required_text(field, "name")?;
        let ty = super::required_text(field, "reported_type")?;
        out.push_str(&format!("    {ty} {name};\n"));
    }
    for method in methods {
        let name = super::required_text(method, "name")?;
        let signature = super::required_text(method, "reported_signature")?;
        let overload = super::nonnegative_integer(get(method, "overload_index")).unwrap_or(0);
        let (_, body) = apk_method_text(project, class_name, name, Some(format!("#overload:{overload}")))?;
        out.push_str(&indent(&format_method_wrapper(signature, &body), 4));
    }
    out.push_str("}\n");
    Ok(out)
}

fn apk_method_from_inventory(project: &Project, class_name: &str, method_name: &str, descriptor: Option<&str>, class: &Json) -> Result<(String, String), String> {
    let methods = get(class, "methods").array().map_err(|_| "Class inspection returned no methods array".to_string())?;
    let mut candidates: Vec<&Json> = methods.iter().filter(|method| get(method, "name").text().ok() == Some(method_name)).collect();
    if let Some(desc) = descriptor {
        let exact: Vec<_> = candidates.iter().filter(|method| get(method, "dex_descriptor").text().ok().is_some_and(|value| value.ends_with(desc))).copied().collect();
        if !exact.is_empty() { candidates = exact; }
    }
    if candidates.is_empty() { return Err(format!("Method {class_name}.{method_name} was not found")); }
    if candidates.len() > 1 { return Err(format!("Method {class_name}.{method_name} is overloaded; include its DEX descriptor")); }
    let overload = super::nonnegative_integer(get(candidates[0], "overload_index")).unwrap_or(0);
    apk_method_text(project, class_name, method_name, Some(format!("#overload:{overload}")))
}

fn apk_method_text(project: &Project, class_name: &str, method_name: &str, overload_selector: Option<String>) -> Result<(String, String), String> {
    let overload = overload_selector.as_deref().and_then(|value| value.strip_prefix("#overload:")).and_then(|value| value.parse::<u64>().ok()).unwrap_or(0);
    let reply = crate::apk::call("inspect_android_method", &object(vec![
        ("path", text(project.path.as_str())),
        ("class_name", text(class_name)),
        ("method_name", text(method_name)),
        ("overload_index", Json::Num(overload.to_string())),
    ]))?;
    let normalized = get(&reply, "normalized_result");
    let method = get(normalized, "method");
    let signature = get(method, "reported_signature").text().unwrap_or(method_name).to_owned();
    let smali = get(get(normalized, "smali_source"), "text").text().unwrap_or("");
    if smali.trim().is_empty() {
        if let Ok(reason) = get(normalized, "body_unavailable_reason").text() { return Err(format!("Method body unavailable: {reason}")); }
        return Err(format!("Method {class_name}.{method_name} has no decoded body"));
    }
    if !is_smali_listing(smali) {
        let representation = get(normalized, "representation").text().unwrap_or("unknown");
        return Err(format!("Method {class_name}.{method_name} has no Dalvik listing to translate; the Android reader's body rendering is {representation}"));
    }
    Ok((signature, structure_dex_flow(&translate_smali_complete(smali)?)))
}

/// A smali listing is the Dalvik listing the Android reader produces: a
/// `.method` directive opening the method, the directives and opcodes of
/// its body, and the `.end method` that closes it. Any other text in that
/// field is another rendering of the same body — the reader's structured
/// source output, or the notice it writes when it declines to list a
/// method — and it is refused by name instead of being translated as if it
/// were Dalvik.
fn is_smali_listing(text: &str) -> bool {
    text.lines().map(str::trim).any(|line| line.starts_with(".method "))
}

fn format_method_wrapper(signature: &str, body: &str) -> String {
    let signature = signature.trim();
    if body.trim().is_empty() { return format!("{signature};\n"); }
    format!("{signature} {{\n{}\n}}\n", indent(body, 4))
}

fn decompile_native(project: &Project, address: &str, kind: &str) -> Result<(String, Vec<String>), String> {
    if kind == "type" { return Err("The native target has no recovered Java or DEX type at this selector".into()); }
    Ok((native_pseudocode(project, address)?, vec!["Native output includes available ABI parameter types, stack-local widths, and debug source-line mappings; register types and structured control flow remain incomplete.".into()]))
}

fn native_pseudocode(project: &Project, address: &str) -> Result<String, String> {
    let args = object(vec![
        ("procedure", text(address)),
        ("document", text(project.path.as_str())),
    ]);
    let info = crate::procedures::call("procedure_info", &args)?;
    let decoded = crate::procedures::call("read_function_instructions", &args)?;
    let instructions = get(&decoded, "instructions").array().map_err(|_| format!("Native decoded instructions for {address} were not an array"))?;
    let instructions = instructions.iter().map(|line| line.text().map(str::to_owned).map_err(|_| "Native decoded instruction was not text".to_string())).collect::<Result<Vec<_>, _>>()?;
    // An exact PDB address match wins first; only a mid-function address
    // falls back to the containing function.
    let pdb_function = native_address_number(address).and_then(|value| project.pdb_layout.as_ref()
        .and_then(|layout| layout.function_at(value).or_else(|| layout.function_containing(value))));
    let pdb_name = pdb_function.map(|function| function.name.as_str());
    let name = pdb_name.or_else(|| project.procedures.iter()
        .find(|row| super::get(row, "address").text().ok() == Some(address))
        .and_then(|row| super::get(row, "value").text().or_else(|_| super::get(row, "name").text()).ok())
    ).unwrap_or(address);
    render_native_source(name, &instructions, &info, project.pdb_layout.as_ref(), pdb_function)
}

#[derive(Clone)]
struct NativeInstruction {
    address: u64,
    size: u8,
    mnemonic: String,
    operands: Vec<String>,
}

struct NativeParameter {
    name: String,
    ty: String,
    location: String,
}

struct NativeSignature {
    calling_convention: String,
    return_type: String,
    parameters: Vec<NativeParameter>,
}

#[derive(Clone)]
struct NativeCompare {
    left: String,
    right: String,
    test: bool,
    floating: bool,
    gate: Option<String>,
    fallback_nzcv: Option<u8>,
}

#[derive(Default)]
struct NativeValues {
    registers: std::collections::BTreeMap<String, String>,
    stack: std::collections::BTreeMap<String, String>,
    argument_registers: Vec<String>,
    written_arguments: std::collections::BTreeSet<usize>,
    defined_registers: std::collections::BTreeSet<String>,
    next_call_result: usize,
}

fn render_native_source(
    name: &str,
    encoded: &[String],
    info: &Json,
    pdb: Option<&super::pdb::PdbLayout>,
    pdb_function: Option<&super::pdb::PdbFunction>,
) -> Result<String, String> {
    let decoded = encoded.iter().filter_map(|line| parse_native_instruction(line)).collect::<Vec<_>>();
    if decoded.is_empty() { return Err(format!("No decoded instructions were produced for {name}")); }
    let is_arm64 = decoded.iter().any(|instruction| native_is_arm64(&instruction.operands));
    let decoded = decoded.into_iter().map(|instruction| if is_arm64 { decode_native_unallocated(instruction) } else { instruction }).collect::<Vec<_>>();
    let instructions = reachable_native_instructions(&decoded);
    if instructions.is_empty() { return Err(format!("No reachable instructions were produced for {name}")); }
    let mut signature = native_signature(get(info, "signature"));
    if let Some(function) = pdb_function { merge_pdb_signature(&mut signature, function, is_arm64); }
    let windows_abi = signature.calling_convention == "windows-x64";
    let mut values = NativeValues::default();
    values.argument_registers = native_call_registers(is_arm64, windows_abi);
    let mut arguments = Vec::new();
    let mut argument_names = std::collections::BTreeSet::new();
    for parameter in &signature.parameters {
        let mut arg_name = native_identifier(&parameter.name, "arg");
        if !argument_names.insert(arg_name.clone()) {
            let base = arg_name.clone();
            let mut suffix = 2usize;
            while !argument_names.insert(format!("{base}_{suffix}")) { suffix += 1; }
            arg_name = format!("{base}_{suffix}");
        }
        let location = parameter.location.as_str();
        if location.is_empty() { continue; }
        let ty = parameter.ty.replace(['\r', '\n'], " ");
        arguments.push(format!("{ty} {arg_name}"));
        for alias in native_register_aliases(location) { values.registers.insert(alias, arg_name.clone()); }
    }
    let mut identifier = String::new();
    for character in name.chars() { identifier.push(if character.is_ascii_alphanumeric() || character == '_' { character } else { '_' }); }
    if identifier.is_empty() { identifier.push_str("function"); }
    if identifier.as_bytes()[0].is_ascii_digit() { identifier.insert_str(0, "sub_"); }
    let return_type = signature.return_type.replace(['\r', '\n'], " ");
    let mut output = format!("{return_type} {identifier}({}) {{\n", arguments.join(", "));
    let mut typed_locals = std::collections::BTreeMap::<String, (String, Option<u64>)>::new();
    if let Ok(locals) = get(info, "locals").array() {
        for local in locals {
            let Some(name) = get(local, "name").text().ok() else { continue; };
            let name = native_identifier(name, "local");
            let ty = get(local, "type").text().unwrap_or("unknown").replace(['\r', '\n'], " ");
            let width = native_local_width(local);
            typed_locals.entry(name).and_modify(|current| {
                if current.0 == "unknown" && ty != "unknown" { current.0 = ty.clone(); }
                current.1 = current.1.max(width);
            }).or_insert((ty, width));
        }
    }
    let mut local_names = std::collections::BTreeSet::new();
    let mut compare = None::<NativeCompare>;
    let mut prior_source = None::<(String, u32)>;
    let mut branch_targets = std::collections::BTreeMap::<usize, usize>::new();
    let mut target_uses = std::collections::BTreeMap::<usize, usize>::new();
    for (index, instruction) in instructions.iter().enumerate() {
        if let Some(target) = native_branch_target(instruction) {
            if let Some(target_index) = instructions.iter().position(|candidate| candidate.address == target) {
                branch_targets.insert(index, target_index);
                *target_uses.entry(target_index).or_default() += 1;
            }
        }
    }
    let mut loop_back_edges = std::collections::BTreeMap::<usize, usize>::new();
    let mut structured_targets = std::collections::BTreeSet::<usize>::new();
    let mut consumed = std::collections::BTreeSet::<usize>::new();
    for (&index, &target_index) in &branch_targets {
        if target_uses.get(&target_index).copied().unwrap_or(0) != 1 { continue; }
        let instruction = &instructions[index];
        if native_conditional_branch(&instruction.mnemonic) && target_index < index {
            loop_back_edges.insert(index, target_index);
            structured_targets.insert(target_index);
        } else if native_conditional_branch(&instruction.mnemonic)
            && target_index == index.saturating_add(2)
            && instructions.get(index + 1).is_some_and(|next| native_return_instruction(&next.mnemonic))
        {
            structured_targets.insert(target_index);
            consumed.insert(index + 1);
        }
    }
    let loop_heads: std::collections::BTreeSet<usize> = loop_back_edges.values().copied().collect();
    let early_returns: std::collections::BTreeSet<usize> = consumed.iter().map(|index| index - 1).collect();
    let mut indent_level = 1usize;
    for (index, instruction) in instructions.iter().enumerate() {
        if consumed.contains(&index) { continue; }
        if loop_heads.contains(&index) {
            let indent = "    ".repeat(indent_level);
            output.push_str(&format!("{indent}do {{\n"));
            indent_level += 1;
        }
        if let Some(line) = pdb.and_then(|layout| {
            let function = layout.function_containing(instruction.address)?;
            let source = layout.source_line_at(instruction.address)?;
            (source.address >= function.address
                && source.address < function.address.saturating_add(u64::from(function.size)))
                .then_some(source)
        }) {
            let mapping = (line.file.clone(), line.line);
            if prior_source.as_ref() != Some(&mapping) {
                let file = std::path::Path::new(&line.file).file_name().and_then(|value| value.to_str()).unwrap_or(&line.file);
                let file = file.chars().map(|character| if character.is_control() { '_' } else { character }).collect::<String>();
                let source_indent = "    ".repeat(indent_level);
                output.push_str(&format!("{source_indent}// source: {file}:{}\n", line.line));
                prior_source = Some(mapping);
            }
        }
        if target_uses.get(&index).copied().unwrap_or(0) > 0 && !structured_targets.contains(&index) {
            let label_indent = "    ".repeat(indent_level);
            output.push_str(&format!("{label_indent}L_{:x}:\n", instruction.address));
        }
        let indent = "    ".repeat(indent_level);
        let mnemonic = instruction.mnemonic.to_ascii_lowercase();
        if native_conditional_branch(&mnemonic) {
            let condition = native_condition(&mnemonic, &instruction.operands, compare.as_ref(), &values);
            if early_returns.contains(&index) {
                output.push_str(&format!("{indent}if (!({condition})) {}\n", native_return_statement(&values, is_arm64)));
                continue;
            }
            if loop_back_edges.contains_key(&index) {
                indent_level = indent_level.saturating_sub(1);
                let closing_indent = "    ".repeat(indent_level);
                output.push_str(&format!("{closing_indent}}} while ({condition});\n"));
                compare = None;
                continue;
            }
            if let Some(target) = native_branch_target(instruction) {
                let destination = if branch_targets.contains_key(&index) { format!("L_{target:x}") } else { format!("0x{target:x}") };
                output.push_str(&format!("{indent}if ({condition}) goto {destination};\n"));
            } else { output.push_str(&format!("{indent}if ({condition}) goto_indirect({});\n", native_operand(&instruction.operands, 0, &values))); }
            continue;
        }
        if native_unconditional_branch(&mnemonic) {
            if let Some(target) = native_branch_target(instruction) {
                if let Some(target_index) = branch_targets.get(&index).copied() {
                    let _ = target_index;
                    output.push_str(&format!("{indent}goto L_{target:x};\n"));
                } else { output.push_str(&format!("{indent}goto 0x{target:x};\n")); }
            } else { output.push_str(&format!("{indent}goto_indirect({});\n", native_operand(&instruction.operands, 0, &values))); }
            continue;
        }
        if native_call_instruction(&mnemonic) {
            let target = instruction.operands.first().map(String::as_str).ok_or_else(|| format!("Native call at 0x{:x} has no decoded target", instruction.address))?;
            let mut call_args = Vec::new();
            let argument_count = values.written_arguments.iter().copied().max().map(|index| index + 1).unwrap_or(0);
            for (register, expression) in values.argument_registers.iter().take(argument_count).cloned().enumerate() {
                if let Some(value) = values.registers.get(&expression) { call_args.push(value.clone()); }
                else if values.written_arguments.contains(&register) { call_args.push(expression); }
                else { call_args.push(expression); }
            }
            let call_name = native_call_name(target);
            let expression = format!("{call_name}({})", call_args.join(", "));
            let result_name = format!("call_result_{}", values.next_call_result);
            values.next_call_result += 1;
            output.push_str(&format!("{indent}let {result_name} = {expression};\n"));
            let return_reg = if is_arm64 { "x0" } else { "rax" };
            values.registers.insert(return_reg.into(), result_name);
            values.defined_registers.insert(return_reg.into());
            values.written_arguments.clear();
            compare = None;
            continue;
        }
        if native_return_instruction(&mnemonic) {
            output.push_str(&format!("{indent}{}\n", native_return_statement(&values, is_arm64)));
            continue;
        }
        if matches!(mnemonic.as_str(), "ccmp"|"ccmn") && instruction.operands.len() >= 4 {
            let previous_condition = native_condition_code(&instruction.operands[3], compare.as_ref(), &values);
            let flags = instruction.operands[2].trim().trim_start_matches('#');
            let fallback_nzcv = parse_dex_integer(flags).and_then(|value| u8::try_from(value).ok()).unwrap_or(0) & 0x0f;
            let compare_mnemonic = if mnemonic == "ccmn" { "cmn" } else { "cmp" };
            let mut next = native_flag_comparison(compare_mnemonic, &instruction.operands[..2], &values)
                .ok_or_else(|| format!("Native conditional compare at 0x{:x} has malformed operands", instruction.address))?;
            next.gate = Some(previous_condition.clone());
            next.fallback_nzcv = Some(fallback_nzcv);
            compare = Some(next);
            output.push_str(&format!("{indent}conditional_compare_flags({previous_condition}, {}, {}, {fallback_nzcv});\n", native_operand(&instruction.operands, 0, &values), native_operand(&instruction.operands, 1, &values)));
            continue;
        }
        if native_compare_instruction(&mnemonic) {
            compare = native_flag_comparison(&mnemonic, &instruction.operands, &values);
            continue;
        }
        let updated_flags = native_flag_comparison(&mnemonic, &instruction.operands, &values);
        if let Some((local, statement)) = lift_native_operation(instruction, &mut values, compare.as_ref()) {
            if updated_flags.is_some() { compare = updated_flags; }
            else if matches!(mnemonic.as_str(), "adcs"|"sbcs") { compare = None; }
            if let Some(local) = local { local_names.insert(local); }
            collect_native_locals(&statement, &mut local_names);
            if !statement.is_empty() { output.push_str(&format!("{indent}{statement}\n")); }
        } else {
            return Err(format!("Native instruction {} at 0x{:x} has no source-level translation", instruction.mnemonic, instruction.address));
        }
    }
    if !local_names.is_empty() {
        let declarations = local_names.into_iter().map(|name| {
            let declaration = typed_locals.get(&name).map(|(ty, width)| {
                if ty == "unknown" {
                    match width { Some(width) => format!("unknown {name}; // stack value width {width} bits\n"), None => format!("unknown {name};\n") }
                } else { format!("{ty} {name};\n") }
            }).unwrap_or_else(|| format!("unknown {name};\n"));
            format!("    {declaration}")
        }).collect::<String>();
        output.insert_str(output.find('\n').unwrap_or(output.len()) + 1, &declarations);
    }
    output.push_str("}\n");
    Ok(structure_linear_flow(&output))
}

fn native_identifier(value: &str, fallback: &str) -> String {
    let mut identifier = value.chars().map(|character| {
        if character.is_ascii_alphanumeric() || character == '_' { character } else { '_' }
    }).collect::<String>();
    if identifier.is_empty() { identifier.push_str(fallback); }
    if identifier.as_bytes()[0].is_ascii_digit() { identifier.insert(0, '_'); }
    identifier
}

fn native_signature(value: &Json) -> NativeSignature {
    match value {
        Json::Obj(_) => {
            let parameters = get(value, "parameters").array().ok().into_iter().flatten().filter_map(|parameter| {
                Some(NativeParameter {
                    name: get(parameter, "name").text().ok()?.to_owned(),
                    ty: get(parameter, "type").text().unwrap_or("unknown").to_owned(),
                    location: get(parameter, "location").text().unwrap_or("").to_owned(),
                })
            }).collect();
            NativeSignature {
                calling_convention: get(value, "calling_convention").text().unwrap_or("unknown").to_owned(),
                return_type: get(value, "return_type").text().unwrap_or("unknown").to_owned(),
                parameters,
            }
        }
        Json::Str(text) => parse_native_signature_text(text).unwrap_or_else(|| NativeSignature {
            calling_convention: "unknown".into(),
            return_type: "unknown".into(),
            parameters: Vec::new(),
        }),
        _ => NativeSignature {
            calling_convention: "unknown".into(),
            return_type: "unknown".into(),
            parameters: Vec::new(),
        },
    }
}

fn merge_pdb_signature(signature: &mut NativeSignature, function: &super::pdb::PdbFunction, is_arm64: bool) {
    let Some(pdb) = function.signature.as_ref() else { return; };
    if pdb.return_type == "unknown" || (pdb.return_type == "void" && pdb.parameter_types.is_empty()) { return; }
    signature.return_type = pdb.return_type.clone();

    let windows_abi = signature.calling_convention == "windows-x64";
    let registers = native_call_registers(is_arm64, windows_abi);
    let current = std::mem::take(&mut signature.parameters);
    signature.parameters = pdb.parameter_types.iter().enumerate().map(|(index, ty)| {
        let existing = current.get(index);
        NativeParameter {
            name: existing.map(|parameter| parameter.name.clone()).unwrap_or_else(|| format!("arg{}", index + 1)),
            ty: if ty == "unknown" { existing.map(|parameter| parameter.ty.clone()).unwrap_or_else(|| "unknown".into()) } else { ty.clone() },
            location: existing.map(|parameter| parameter.location.clone()).filter(|location| !location.is_empty())
                .or_else(|| registers.get(index).cloned()).unwrap_or_default(),
        }
    }).collect();
}

fn parse_native_signature_text(text: &str) -> Option<NativeSignature> {
    let convention_marker = "[calling_convention=";
    let signature_end = text.find(convention_marker).unwrap_or(text.len());
    let declaration = text.get(..signature_end)?.trim();
    let open = declaration.find('(')?;
    let close = declaration.rfind(')')?;
    if close < open { return None; }
    let name_and_type = declaration[..open].trim();
    let return_type = name_and_type.rsplit_once(char::is_whitespace)?.0.trim().to_owned();
    let parameter_text = declaration.get(open + 1..close)?.trim();
    let mut parameters = Vec::new();
    if !parameter_text.is_empty() && parameter_text != "void" && parameter_text != "..." {
        for parameter in split_native_signature_parameters(parameter_text) {
            let parameter = parameter.trim();
            if parameter.is_empty() { continue; }
            let (declaration, metadata) = parameter.split_once(" [index=").unwrap_or((parameter, ""));
            let Some((ty, name)) = declaration.trim().rsplit_once(char::is_whitespace) else { continue; };
            let location = metadata.split_once("location=").map(|(_, value)| {
                value.split(|character| character == ',' || character == ']').next().unwrap_or("").trim().to_owned()
            }).unwrap_or_default();
            parameters.push(NativeParameter { name: name.trim().to_owned(), ty: ty.trim().to_owned(), location });
        }
    }
    let calling_convention = text.get(signature_end + convention_marker.len()..)
        .and_then(|value| value.split(';').next()).unwrap_or("unknown").trim().to_owned();
    Some(NativeSignature { calling_convention, return_type, parameters })
}

fn split_native_signature_parameters(text: &str) -> Vec<&str> {
    let mut values = Vec::new();
    let mut start = 0usize;
    let mut square = 0i32;
    let mut angle = 0i32;
    let mut paren = 0i32;
    for (index, character) in text.char_indices() {
        match character {
            '[' => square += 1,
            ']' => square -= 1,
            '<' => angle += 1,
            '>' => angle -= 1,
            '(' => paren += 1,
            ')' => paren -= 1,
            ',' if square == 0 && angle == 0 && paren == 0 => { values.push(text[start..index].trim()); start = index + 1; }
            _ => {}
        }
    }
    if start < text.len() { values.push(text[start..].trim()); }
    values
}

fn native_local_width(local: &Json) -> Option<u64> {
    if let Some(width) = super::nonnegative_integer(get(local, "size_bits")) { return Some(width); }
    let description = get(local, "description").text().ok()?;
    let digits = description.split("width is ").nth(1)?.split_whitespace().next()?;
    digits.parse().ok()
}

fn native_return_statement(values: &NativeValues, is_arm64: bool) -> String {
    let register = if is_arm64 { "x0" } else { "rax" };
    values.registers.get(register)
        .filter(|value| values.defined_registers.contains(register) || value.starts_with("arg"))
        .map(|value| format!("return {value};"))
        .unwrap_or_else(|| "return;".into())
}

fn parse_native_instruction(line: &str) -> Option<NativeInstruction> {
    let mut parts = line.split_whitespace();
    let address = parts.next()?.strip_prefix("0x")?;
    let address = u64::from_str_radix(address, 16).ok()?;
    let mut text = Vec::new();
    let mut begun = false;
    let mut size = 0u8;
    for token in parts {
        if !begun && token.len() == 2 && token.bytes().all(|byte| byte.is_ascii_hexdigit()) { size = size.saturating_add(1); continue; }
        begun = true;
        text.push(token);
    }
    if text.is_empty() { return None; }
    let joined = text.join(" ");
    let (mnemonic, operands) = joined.split_once(char::is_whitespace).unwrap_or((&joined, ""));
    Some(NativeInstruction { address, size, mnemonic: mnemonic.to_ascii_lowercase(), operands: split_native_operands(operands) })
}

fn reachable_native_instructions(instructions: &[NativeInstruction]) -> Vec<NativeInstruction> {
    let mut by_address = std::collections::BTreeMap::<u64, usize>::new();
    for (index, instruction) in instructions.iter().enumerate() { by_address.entry(instruction.address).or_insert(index); }
    let mut reachable = std::collections::BTreeSet::<usize>::new();
    let mut pending = vec![0usize];
    while let Some(index) = pending.pop() {
        let Some(instruction) = instructions.get(index) else { continue; };
        if !reachable.insert(index) { continue; }
        let fallthrough = instruction.address.checked_add(u64::from(instruction.size)).and_then(|address| by_address.get(&address).copied());
        let mnemonic = instruction.mnemonic.as_str();
        if native_conditional_branch(mnemonic) {
            if let Some(target) = native_branch_target(instruction).and_then(|address| by_address.get(&address).copied()) { pending.push(target); }
            if let Some(next) = fallthrough { pending.push(next); }
        } else if native_unconditional_branch(mnemonic) {
            if let Some(target) = native_branch_target(instruction).and_then(|address| by_address.get(&address).copied()) { pending.push(target); }
        } else if native_return_instruction(mnemonic) || matches!(mnemonic, "brk"|"udf"|"undefined_encoding"|"hlt"|"eret"|"drps"|"ud2"|"int3") {
            continue;
        } else if let Some(next) = fallthrough {
            pending.push(next);
        }
    }
    instructions.iter().enumerate().filter_map(|(index, instruction)| reachable.contains(&index).then_some(instruction.clone())).collect()
}

fn decode_native_unallocated(mut instruction: NativeInstruction) -> NativeInstruction {
    if instruction.mnemonic != "unallocated" { return instruction; }
    let word = instruction.operands.first().and_then(|value| {
        let raw = value.trim().strip_prefix("0x").or_else(|| value.trim().strip_prefix("0X"))?;
        u32::from_str_radix(raw, 16).ok()
    });
    let Some(word) = word else { return instruction; };
    let fixed = word & 0xbf3ffc00;
    let q = (word >> 30) & 1;
    let size = (word >> 22) & 3;
    let rd = word & 0x1f;
    let rn = (word >> 5) & 0x1f;
    let rm = (word >> 16) & 0x1f;
    if word & 0x9f800400 == 0x0f000400
        && (word >> 19) & 0x0f == 0
        && (word >> 29) & 0x1 == 1
        && (word >> 11) & 0x1f == 0b10010
    {
        instruction.mnemonic = "undefined_encoding".into();
        instruction.operands = vec![format!("0x{word:08x}")];
    } else if word & 0xffe0fc00 == 0x5e000400 {
        let imm5 = (word >> 16) & 0x1f;
        let element_size = imm5.trailing_zeros();
        if imm5 == 0 || element_size > 3 { return instruction; }
        let element = ["b", "h", "s", "d"][element_size as usize];
        let lane = imm5 >> (element_size + 1);
        instruction.mnemonic = "mov".into();
        instruction.operands = vec![format!("{element}{rd}"), format!("v{rn}.{element}[{lane}]")];
    } else if fixed == 0x0e205800 && size == 0 {
        let arrangement = if q == 0 { "8b" } else { "16b" };
        instruction.mnemonic = "cnt".into();
        instruction.operands = vec![format!("v{rd}.{arrangement}"), format!("v{rn}.{arrangement}")];
    } else if fixed == 0x2e303800 {
        let (arrangement, destination) = match (size, q) {
            (0, 0) => ("8b", "h"), (0, 1) => ("16b", "h"),
            (1, 0) => ("4h", "s"), (1, 1) => ("8h", "s"),
            (2, 1) => ("4s", "d"), _ => return instruction,
        };
        instruction.mnemonic = "uaddlv".into();
        instruction.operands = vec![format!("{destination}{rd}"), format!("v{rn}.{arrangement}")];
    } else if word & 0xfff8fc00 == 0x6f00e400 {
        let imm8 = (((word >> 16) & 0x7) << 5) | ((word >> 5) & 0x1f);
        let immediate = (0..8).filter(|bit| imm8 & (1 << bit) != 0).fold(0u64, |value, bit| value | (0xffu64 << (bit * 8)));
        instruction.mnemonic = "movi".into();
        instruction.operands = vec![format!("v{rd}.2d"), format!("#0x{immediate:x}")];
    } else if word & 0xbf20fc00 == 0x2e208c00 {
        let Some(arrangement) = native_vector_arrangement(q, size) else { return instruction; };
        instruction.mnemonic = "cmeq".into();
        instruction.operands = vec![format!("v{rd}.{arrangement}"), format!("v{rn}.{arrangement}"), format!("v{rm}.{arrangement}")];
    } else if word & 0xbf20fc00 == 0x0e209800 {
        let Some(arrangement) = native_vector_arrangement(q, size) else { return instruction; };
        instruction.mnemonic = "cmeq".into();
        instruction.operands = vec![format!("v{rd}.{arrangement}"), format!("v{rn}.{arrangement}"), "#0".into()];
    } else if word & 0xbf20fc00 == 0x0e20bc00 {
        let Some(arrangement) = native_vector_arrangement(q, size) else { return instruction; };
        instruction.mnemonic = "addp".into();
        instruction.operands = vec![format!("v{rd}.{arrangement}"), format!("v{rn}.{arrangement}"), format!("v{rm}.{arrangement}")];
    } else if word & 0xbf20fc00 == 0x0e203400 || word & 0xbf20fc00 == 0x2e203400 {
        let Some(arrangement) = native_vector_arrangement(q, size) else { return instruction; };
        instruction.mnemonic = if word & 0x20000000 == 0 { "cmgt" } else { "cmhi" }.into();
        instruction.operands = vec![format!("v{rd}.{arrangement}"), format!("v{rn}.{arrangement}"), format!("v{rm}.{arrangement}")];
    } else if word & 0xbf20fc00 == 0x0e204400 || word & 0xbf20fc00 == 0x2e204400 {
        let Some(arrangement) = native_vector_arrangement(q, size) else { return instruction; };
        instruction.mnemonic = if word & 0x20000000 == 0 { "sshl" } else { "ushl" }.into();
        instruction.operands = vec![format!("v{rd}.{arrangement}"), format!("v{rn}.{arrangement}"), format!("v{rm}.{arrangement}")];
    } else if word & 0xbf3ffc00 == 0x2e205800 {
        let arrangement = if q == 0 { "8b" } else { "16b" };
        instruction.mnemonic = "mvn".into();
        instruction.operands = vec![format!("v{rd}.{arrangement}"), format!("v{rn}.{arrangement}")];
    } else if word & 0xbf3ffc00 == 0x2e20b800 {
        let Some(arrangement) = native_vector_arrangement(q, size) else { return instruction; };
        instruction.mnemonic = "neg".into();
        instruction.operands = vec![format!("v{rd}.{arrangement}"), format!("v{rn}.{arrangement}")];
    } else if word & 0xbfa0fc00 == 0x0e201c00 || word & 0xbfa0fc00 == 0x0ea01c00 {
        let arrangement = if q == 0 { "8b" } else { "16b" };
        instruction.mnemonic = if word & 0x00800000 == 0 { "and" } else { "orr" }.into();
        instruction.operands = vec![format!("v{rd}.{arrangement}"), format!("v{rn}.{arrangement}"), format!("v{rm}.{arrangement}")];
    } else if word & 0xfffffc00 == 0x5ef1b800 {
        instruction.mnemonic = "addp".into();
        instruction.operands = vec![format!("d{rd}"), format!("v{rn}.2d")];
    }
    instruction
}

fn native_vector_arrangement(q: u32, size: u32) -> Option<&'static str> {
    match (q, size) {
        (0, 0) => Some("8b"), (0, 1) => Some("4h"), (0, 2) => Some("2s"),
        (1, 0) => Some("16b"), (1, 1) => Some("8h"), (1, 2) => Some("4s"), (1, 3) => Some("2d"),
        _ => None,
    }
}

fn split_native_operands(text: &str) -> Vec<String> {
    let mut rows = Vec::new();
    let mut start = 0usize;
    let mut depth = 0i32;
    for (index, ch) in text.char_indices() {
        match ch { '['|'('|'{'=>depth += 1, ']'|')'|'}'=>depth -= 1, ',' if depth == 0=>{ rows.push(text[start..index].trim().to_owned()); start = index + 1; }, _=>{} }
    }
    if start < text.len() { rows.push(text[start..].trim().to_owned()); }
    rows
}

fn native_register_aliases(register: &str) -> Vec<String> {
    let value = register.trim().to_ascii_lowercase();
    let mut aliases = vec![value.clone()];
    let vector_base = value.split('.').next().unwrap_or(&value);
    if let Some(number) = vector_base.strip_prefix('v').and_then(|rest| rest.parse::<u8>().ok()) {
        aliases.extend([format!("v{number}"), format!("b{number}"), format!("h{number}"), format!("s{number}"), format!("d{number}"), format!("q{number}")]);
    } else if vector_base.len() > 1 && matches!(vector_base.as_bytes()[0], b'b'|b'h'|b's'|b'd'|b'q') && vector_base[1..].bytes().all(|byte| byte.is_ascii_digit()) {
        if let Ok(number) = vector_base[1..].parse::<u8>() {
            aliases.extend([format!("v{number}"), format!("b{number}"), format!("h{number}"), format!("s{number}"), format!("d{number}"), format!("q{number}")]);
        }
    }
    if let Some(number) = value.strip_prefix('x').and_then(|rest| rest.parse::<u8>().ok()) { aliases.push(format!("w{number}")); }
    if let Some(number) = value.strip_prefix('w').and_then(|rest| rest.parse::<u8>().ok()) { aliases.push(format!("x{number}")); }
    if let Some(number) = value.strip_prefix('r').and_then(|rest| rest.parse::<u8>().ok()) { aliases.extend([format!("r{number}d"), format!("r{number}w"), format!("r{number}b")]); }
    match value.as_str() {
        "rax"=>aliases.extend(["eax".into(),"ax".into(),"al".into(),"ah".into()]),
        "eax"=>aliases.extend(["rax".into(),"ax".into(),"al".into(),"ah".into()]),
        "ax"=>aliases.extend(["rax".into(),"eax".into(),"al".into(),"ah".into()]),
        "rbx"=>aliases.extend(["ebx".into(),"bx".into(),"bl".into(),"bh".into()]),
        "ebx"=>aliases.extend(["rbx".into(),"bx".into(),"bl".into(),"bh".into()]),
        "rcx"=>aliases.extend(["ecx".into(),"cx".into(),"cl".into(),"ch".into()]),
        "ecx"=>aliases.extend(["rcx".into(),"cx".into(),"cl".into(),"ch".into()]),
        "rdx"=>aliases.extend(["edx".into(),"dx".into(),"dl".into(),"dh".into()]),
        "edx"=>aliases.extend(["rdx".into(),"dx".into(),"dl".into(),"dh".into()]),
        "rsi"=>aliases.extend(["esi".into(),"si".into(),"sil".into()]),
        "esi"=>aliases.extend(["rsi".into(),"si".into(),"sil".into()]),
        "rdi"=>aliases.extend(["edi".into(),"di".into(),"dil".into()]),
        "edi"=>aliases.extend(["rdi".into(),"di".into(),"dil".into()]),
        "rbp"=>aliases.extend(["ebp".into(),"bp".into(),"bpl".into()]),
        "ebp"=>aliases.extend(["rbp".into(),"bp".into(),"bpl".into()]),
        "rsp"=>aliases.extend(["esp".into(),"sp".into(),"spl".into()]),
        "esp"=>aliases.extend(["rsp".into(),"sp".into(),"spl".into()]),
        _=>{}
    }
    if value == "sp" { aliases.extend(["wsp".into(), "rsp".into()]); }
    if value == "fp" { aliases.extend(["x29".into(), "w29".into(), "rbp".into(), "ebp".into()]); }
    aliases
}

fn native_operand(operands: &[String], index: usize, values: &NativeValues) -> String {
    let value = operands.get(index).map(String::as_str).unwrap_or("unknown").trim();
    let bare = value.trim_start_matches('#');
    if matches!(bare.to_ascii_lowercase().as_str(), "xzr"|"wzr") { return "0".into(); }
    if let Some(mapped) = values.registers.get(&bare.to_ascii_lowercase()) { return mapped.clone(); }
    if value.starts_with('[') && (value.ends_with(']') || value.ends_with("]!")) {
        return native_memory_name(value, values).unwrap_or_else(|| format!("load({})", native_memory_expression(value, values)));
    }
    value.to_owned()
}

fn native_memory_name(memory: &str, values: &NativeValues) -> Option<String> {
    let mut memory = memory.trim();
    for prefix in ["byte ptr", "word ptr", "dword ptr", "qword ptr", "xmmword ptr", "ymmword ptr", "zmmword ptr"] {
        if let Some(rest) = memory.strip_prefix(prefix) { memory = rest.trim(); break; }
    }
    let inner = memory.trim().trim_end_matches('!').trim_start_matches('[').trim_end_matches(']');
    let components = split_native_operands(inner);
    let (base, offset) = if components.len() > 1 {
        (components.first()?.trim().to_ascii_lowercase(), components.get(1)?.trim().to_owned())
    } else {
        let compact = inner.chars().filter(|character| !character.is_whitespace()).collect::<String>();
        if let Some((base, offset)) = compact.split_once('+') { (base.to_ascii_lowercase(), format!("+{offset}")) }
        else if let Some(index) = compact.char_indices().skip(1).find_map(|(index, character)| (character == '-').then_some(index)) { (compact[..index].to_ascii_lowercase(), compact[index..].to_owned()) }
        else { (compact.to_ascii_lowercase(), "0".to_owned()) }
    };
    if matches!(base.as_str(), "sp" | "wsp" | "rsp" | "x29" | "w29" | "rbp" | "ebp") {
        let offset = offset.trim().trim_start_matches('#');
        let key = format!("{}:{}", base, offset);
        let (sign, magnitude) = if let Some(value) = offset.strip_prefix('-') { ("m", value) } else if let Some(value) = offset.strip_prefix('+') { ("p", value) } else { ("", offset) };
        let name = format!("local_{sign}{}", magnitude.trim_start_matches("0x"));
        let _ = values.stack.get(&key);
        return Some(name);
    }
    None
}

fn native_memory_expression(memory: &str, values: &NativeValues) -> String {
    let mut inner = memory.trim();
    for prefix in ["byte ptr", "word ptr", "dword ptr", "qword ptr", "xmmword ptr", "ymmword ptr", "zmmword ptr"] {
        if let Some(rest) = inner.strip_prefix(prefix) { inner = rest.trim(); break; }
    }
    inner = inner.trim_end_matches('!').trim_start_matches('[').trim_end_matches(']');
    let components = split_native_operands(inner);
    let mapped = components.iter().map(|component| {
        let token_end = component.find(char::is_whitespace).unwrap_or(component.len());
        let token = &component[..token_end];
        values.registers.get(&token.to_ascii_lowercase()).map(|replacement| format!("{replacement}{}", &component[token_end..])).unwrap_or_else(|| component.clone())
    }).collect::<Vec<_>>().join(", ");
    format!("[{mapped}]")
}

fn native_call_registers(is_arm64: bool, windows_abi: bool) -> Vec<String> {
    if is_arm64 { (0..8).map(|index| format!("x{index}")).collect() }
    else if windows_abi { ["rcx", "rdx", "r8", "r9"].iter().map(|value| (*value).into()).collect() }
    else { ["rdi", "rsi", "rdx", "rcx", "r8", "r9"].iter().map(|value| (*value).into()).collect() }
}

fn native_call_name(target: &str) -> String {
    let normalized = target.trim().trim_start_matches("0x");
    if u64::from_str_radix(normalized, 16).is_ok() { format!("sub_{normalized}") }
    else { target.chars().filter(|ch| !matches!(ch, '['|']'|' ')).collect() }
}

fn native_branch_target(instruction: &NativeInstruction) -> Option<u64> {
    if !native_conditional_branch(&instruction.mnemonic) && !native_unconditional_branch(&instruction.mnemonic) { return None; }
    let raw = instruction.operands.last()?.trim();
    if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) { u64::from_str_radix(hex, 16).ok() }
    else { raw.parse::<u64>().ok() }
}

fn native_conditional_branch(mnemonic: &str) -> bool {
    mnemonic.starts_with("b.") || matches!(mnemonic, "cbz"|"cbnz"|"cbzw"|"cbnzw"|"tbz"|"tbnz") || (mnemonic.starts_with('j') && !matches!(mnemonic, "jmp"|"jmpq"))
}

fn native_unconditional_branch(mnemonic: &str) -> bool { matches!(mnemonic, "b"|"br"|"jmp"|"jmpq") }
fn native_call_instruction(mnemonic: &str) -> bool { matches!(mnemonic, "bl"|"blr"|"call"|"callq") }
fn native_return_instruction(mnemonic: &str) -> bool { matches!(mnemonic, "ret"|"retq") }
fn native_compare_instruction(mnemonic: &str) -> bool { matches!(mnemonic, "cmp"|"cmn"|"test"|"tst"|"fcmp"|"fcmpe") }
fn native_condition_flag(condition: &str) -> String {
    let code = condition.trim().to_ascii_lowercase();
    format!("condition_{}", code)
}
fn native_flag_comparison(mnemonic: &str, operands: &[String], values: &NativeValues) -> Option<NativeCompare> {
    let operand = |index: usize| native_operand(operands, index, values);
    match mnemonic {
        "cmp" if operands.len() >= 2 => Some(native_compare(operand(0), operand(1), false, false)),
        "cmn" if operands.len() >= 2 => Some(native_compare(format!("({} + {})", operand(0), operand(1)), "0".into(), false, false)),
        "test"|"tst" if operands.len() >= 2 => Some(native_compare(operand(0), operand(1), true, false)),
        "subs" if operands.len() >= 3 => Some(native_compare(operand(1), operand(2), false, false)),
        "adds" if operands.len() >= 3 => Some(native_compare(format!("({} + {})", operand(1), operand(2)), "0".into(), false, false)),
        "ands" if operands.len() >= 3 => Some(native_compare(operand(1), operand(2), true, false)),
        "bics" if operands.len() >= 3 => Some(native_compare(format!("({} & ~({}))", operand(1), operand(2)), "0".into(), false, false)),
        "fcmp"|"fcmpe" if operands.len() >= 2 => Some(native_compare(operand(0), operand(1), false, true)),
        _ => None,
    }
}

fn native_compare(left: String, right: String, test: bool, floating: bool) -> NativeCompare {
    NativeCompare { left, right, test, floating, gate: None, fallback_nzcv: None }
}

fn native_condition_code(condition: &str, comparison: Option<&NativeCompare>, values: &NativeValues) -> String {
    let code = condition.trim().to_ascii_lowercase();
    if comparison.is_none() { return native_condition_flag(&code); }
    native_condition(&format!("b.{code}"), &[], comparison, values)
}
fn native_is_arm64(operands: &[String]) -> bool { operands.iter().any(|value| {
    let value = value.trim();
    value == "sp" || value == "wsp" || value == "fp" || value == "lr" || value == "xzr" || value == "wzr"
        || value.strip_prefix('x').or_else(|| value.strip_prefix('w')).is_some_and(|digits| !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit()))
}) }

fn native_condition(mnemonic: &str, operands: &[String], comparison: Option<&NativeCompare>, values: &NativeValues) -> String {
    if comparison.is_none() && !matches!(mnemonic, "cbz"|"cbzw"|"cbnz"|"cbnzw"|"tbz"|"tbnz") {
        return native_condition_flag(mnemonic.strip_prefix("b.").unwrap_or(mnemonic));
    }
    if let Some(comparison) = comparison.filter(|value| value.floating) {
        let code = mnemonic.strip_prefix("b.").unwrap_or(mnemonic);
        return match code {
            "eq" => format!("float_ordered_equal({}, {})", comparison.left, comparison.right),
            "ne" => format!("float_unordered_or_not_equal({}, {})", comparison.left, comparison.right),
            "gt" => format!("float_ordered_greater_than({}, {})", comparison.left, comparison.right),
            "ge" => format!("float_ordered_greater_or_equal({}, {})", comparison.left, comparison.right),
            "lt"|"mi" => format!("float_less_than({}, {})", comparison.left, comparison.right),
            "le" => format!("float_unordered_or_less_or_equal({}, {})", comparison.left, comparison.right),
            "hi" => format!("float_unordered_or_greater_than({}, {})", comparison.left, comparison.right),
            "hs"|"cs" => format!("float_unordered_or_greater_or_equal({}, {})", comparison.left, comparison.right),
            "lo"|"cc" => format!("float_less_than({}, {})", comparison.left, comparison.right),
            "ls" => format!("float_ordered_less_or_equal({}, {})", comparison.left, comparison.right),
            "pl" => format!("float_greater_or_equal_or_unordered({}, {})", comparison.left, comparison.right),
            "vs" => format!("float_unordered({}, {})", comparison.left, comparison.right),
            "vc" => format!("float_ordered({}, {})", comparison.left, comparison.right),
            _ => format!("float_condition_{}({}, {})", code, comparison.left, comparison.right),
        };
    }
    if let Some(comparison) = comparison.filter(|value| value.gate.is_some()) {
        let base = native_compare(comparison.left.clone(), comparison.right.clone(), comparison.test, comparison.floating);
        let compared = native_condition(mnemonic, operands, Some(&base), values);
        let fallback = native_nzcv_condition(mnemonic.strip_prefix("b.").unwrap_or(mnemonic), comparison.fallback_nzcv.unwrap_or(0));
        return format!("({} ? ({compared}) : ({fallback}))", comparison.gate.as_deref().unwrap_or("condition_flags"));
    }
    let relation = comparison.map(|value| {
        if value.test { (format!("({} & {})", value.left, value.right), "0".to_owned()) }
        else { (value.left.clone(), value.right.clone()) }
    }).unwrap_or(("left".into(), "right".into()));
    let (left, right) = (relation.0.as_str(), relation.1.as_str());
    match mnemonic {
        "b.eq"|"je"|"jz"=>format!("{left} == {right}"), "b.ne"|"jne"|"jnz"=>format!("{left} != {right}"),
        "b.gt"|"jg"|"jnle"=>format!("{left} > {right}"), "b.ge"|"jge"|"jnl"=>format!("{left} >= {right}"),
        "b.lt"|"jl"|"jnge"=>format!("{left} < {right}"), "b.le"|"jle"|"jng"=>format!("{left} <= {right}"),
        "b.hi"|"ja"|"jnbe"=>format!("(unsigned){left} > (unsigned){right}"), "b.hs"|"b.cs"|"jae"|"jnb"|"jnc"=>format!("(unsigned){left} >= (unsigned){right}"),
        "b.lo"|"b.cc"|"jb"|"jnae"|"jc"=>format!("(unsigned){left} < (unsigned){right}"), "b.ls"|"jbe"|"jna"=>format!("(unsigned){left} <= (unsigned){right}"),
        "b.mi"=>format!("(signed){left} < 0"), "b.pl"=>format!("(signed){left} >= 0"),
        "b.vs"=>"condition_vs".into(), "b.vc"=>"condition_vc".into(), "b.al"=>"true".into(), "b.nv"=>"false".into(),
        "cbz"|"cbzw"=>format!("{} == 0", native_operand(operands, 0, values)), "cbnz"|"cbnzw"=>format!("{} != 0", native_operand(operands, 0, values)),
        "tbz"=>format!("bit({}, {}) == 0", operands.first().map(String::as_str).unwrap_or("value"), operands.get(1).map(String::as_str).unwrap_or("0")),
        "tbnz"=>format!("bit({}, {}) != 0", operands.first().map(String::as_str).unwrap_or("value"), operands.get(1).map(String::as_str).unwrap_or("0")),
        _=>"condition_flags".into(),
    }
}

fn native_nzcv_condition(condition: &str, nzcv: u8) -> String {
    let n = nzcv & 0b1000 != 0;
    let z = nzcv & 0b0100 != 0;
    let c = nzcv & 0b0010 != 0;
    let v = nzcv & 0b0001 != 0;
    let value = match condition.trim().trim_start_matches("b.") {
        "eq" => z, "ne" => !z, "gt" => !z && n == v, "ge" => n == v,
        "lt" => n != v, "le" => z || n != v, "hi" => c && !z,
        "hs"|"cs" => c, "lo"|"cc" => !c, "ls" => !c || z,
        "mi" => n, "pl" => !n, "vs" => v, "vc" => !v,
        "al" => true, "nv" => false, _ => return format!("condition_{}({nzcv})", condition.trim()),
    };
    value.to_string()
}

fn lift_native_operation(instruction: &NativeInstruction, values: &mut NativeValues, comparison: Option<&NativeCompare>) -> Option<(Option<String>, String)> {
    let mnemonic = instruction.mnemonic.as_str();
    let operands = &instruction.operands;
    let get = |index: usize, values: &NativeValues| native_operand(operands, index, values);
    let dest = operands.first().map(|value| value.trim().trim_matches(|ch| ch == '{' || ch == '}').trim().to_ascii_lowercase()).unwrap_or_default();
    if matches!(mnemonic, "nop"|"bti"|"hint"|"yield"|"wfe"|"wfi"|"sevl"|"endbr64"|"endbr32") { return Some((None, String::new())); }
    if mnemonic == "brk" { return Some((None, format!("breakpoint({});", operands.first().map(String::as_str).unwrap_or("0")))); }
    if mnemonic == "udf" { return Some((None, format!("undefined_instruction({});", operands.first().map(String::as_str).unwrap_or("0")))); }
    if mnemonic == "undefined_encoding" { return Some((None, format!("undefined_instruction_encoding({});", operands.first().map(String::as_str).unwrap_or("unknown")))); }
    if mnemonic == "mrs" && operands.len() >= 2 {
        let value = format!("read_system_register({})", operands[1]);
        set_native_register(values, &dest, value.clone());
        return Some((None, format!("{} = {value};", native_register_name(&dest))));
    }
    if mnemonic == "msr" && operands.len() >= 2 {
        return Some((None, format!("write_system_register({}, {});", operands[0], get(1, values))));
    }
    if matches!(mnemonic, "cas"|"casa"|"casl"|"casal") && operands.len() >= 3 {
        let ordering = match mnemonic { "casa" => "acquire", "casl" => "release", "casal" => "acquire_release", _ => "relaxed" };
        let expected = get(0, values);
        let replacement = get(1, values);
        let memory = native_memory_expression(&operands[2], values);
        let value = format!("atomic_compare_exchange_{ordering}({memory}, {expected}, {replacement})");
        set_native_register(values, &dest, value.clone());
        return Some((None, format!("{} = {value};", native_register_name(&dest))));
    }
    if matches!(mnemonic, "swp"|"swpa"|"swpl"|"swpal") && operands.len() >= 3 {
        let ordering = match mnemonic { "swpa" => "acquire", "swpl" => "release", "swpal" => "acquire_release", _ => "relaxed" };
        let replacement = get(0, values);
        let memory = native_memory_expression(&operands[2], values);
        let value = format!("atomic_swap_{ordering}({memory}, {replacement})");
        set_native_register(values, &operands[1], value.clone());
        return Some((None, format!("{} = {value};", native_register_name(&operands[1]))));
    }
    if mnemonic.starts_with("st1") && operands.iter().any(|value| value.contains('/') || value.starts_with('p')) {
        return Some((None, format!("store_predicated_vector_lanes({});", operands.join(", "))));
    }
    if mnemonic == "cnt" && operands.len() >= 2 {
        let value = format!("count_bits_per_byte({})", get(1, values));
        set_native_register(values, &dest, value.clone());
        return Some((None, format!("{} = {value};", native_register_name(&dest))));
    }
    if mnemonic == "uaddlv" && operands.len() >= 2 {
        let value = format!("sum_vector_unsigned({})", get(1, values));
        set_native_register(values, &dest, value.clone());
        return Some((None, format!("{} = {value};", native_register_name(&dest))));
    }
    if mnemonic == "movi" && operands.len() >= 2 {
        let value = format!("vector_splat({})", get(1, values));
        set_native_register(values, &dest, value.clone());
        return Some((None, format!("{} = {value};", native_register_name(&dest))));
    }
    if mnemonic == "addp" && operands.len() == 2 {
        let value = format!("pairwise_sum_lanes({})", get(1, values));
        set_native_register(values, &dest, value.clone());
        return Some((None, format!("{} = {value};", native_register_name(&dest))));
    }
    if mnemonic == "addp" && operands.len() >= 3 {
        let value = format!("pairwise_add_lanes({}, {})", get(1, values), get(2, values));
        set_native_register(values, &dest, value.clone());
        return Some((None, format!("{} = {value};", native_register_name(&dest))));
    }
    if matches!(mnemonic, "cmgt" | "cmhi") && operands.len() >= 3 {
        let comparison = if mnemonic == "cmgt" { "signed" } else { "unsigned" };
        let value = format!("compare_{comparison}_greater_lanes({}, {})", get(1, values), get(2, values));
        set_native_register(values, &dest, value.clone());
        return Some((None, format!("{} = {value};", native_register_name(&dest))));
    }
    if matches!(mnemonic, "sshl" | "ushl") && operands.len() >= 3 {
        let signedness = if mnemonic == "sshl" { "signed" } else { "unsigned" };
        let value = format!("shift_{signedness}_lanes_by_signed_counts({}, {})", get(1, values), get(2, values));
        set_native_register(values, &dest, value.clone());
        return Some((None, format!("{} = {value};", native_register_name(&dest))));
    }
    if matches!(mnemonic, "zip1"|"zip2"|"trn1"|"trn2"|"uzp1"|"uzp2") && operands.len() >= 3 {
        let operation = match mnemonic { "zip1" => "interleave_low_lanes", "zip2" => "interleave_high_lanes", "trn1" => "transpose_even_lanes", "trn2" => "transpose_odd_lanes", "uzp1" => "unzip_even_lanes", _ => "unzip_odd_lanes" };
        let value = format!("{operation}({}, {})", get(1, values), get(2, values));
        set_native_register(values, &dest, value.clone());
        return Some((None, format!("{} = {value};", native_register_name(&dest))));
    }
    if matches!(mnemonic, "uxtl"|"uxtl2"|"sxtl"|"sxtl2") && operands.len() >= 2 {
        let signedness = if mnemonic.starts_with('s') { "signed" } else { "unsigned" };
        let half = if mnemonic.ends_with('2') { "upper" } else { "lower" };
        let value = format!("widen_{signedness}_{half}_lanes({})", get(1, values));
        set_native_register(values, &dest, value.clone());
        return Some((None, format!("{} = {value};", native_register_name(&dest))));
    }
    if matches!(mnemonic, "uaddw"|"uaddw2"|"saddw"|"saddw2") && operands.len() >= 3 {
        let signedness = if mnemonic.starts_with('s') { "signed" } else { "unsigned" };
        let half = if mnemonic.ends_with('2') { "upper" } else { "lower" };
        let value = format!("({} + widen_{signedness}_{half}_lanes({}))", get(1, values), get(2, values));
        set_native_register(values, &dest, value.clone());
        return Some((None, format!("{} = {value};", native_register_name(&dest))));
    }
    if mnemonic == "extr" && operands.len() >= 4 {
        let width = if dest.starts_with('w') { 32 } else { 64 };
        let shift = operands[3].trim().trim_start_matches('#');
        let value = format!("extract_register_pair({}, {}, {shift}, {width})", get(1, values), get(2, values));
        set_native_register(values, &dest, value.clone());
        return Some((None, format!("{} = {value};", native_register_name(&dest))));
    }
    if matches!(mnemonic, "ucvtf"|"scvtf") && operands.len() >= 2 {
        let source_width = if operands[1].trim().starts_with('x') { 64 } else { 32 };
        let destination_width = if dest.starts_with('d') { 64 } else { 32 };
        let conversion = if mnemonic == "ucvtf" { "unsigned_integer_to_float" } else { "signed_integer_to_float" };
        let value = format!("{conversion}({}, {source_width}, {destination_width})", get(1, values));
        set_native_register(values, &dest, value.clone());
        return Some((None, format!("{} = {value};", native_register_name(&dest))));
    }
    if matches!(mnemonic, "fadd"|"fsub"|"fmul"|"fdiv") && operands.len() >= 3 {
        let operator = match mnemonic { "fadd" => "+", "fsub" => "-", "fmul" => "*", _ => "/" };
        let value = format!("({} {operator} {})", get(1, values), get(2, values));
        set_native_register(values, &dest, value.clone());
        return Some((None, format!("{} = {value};", native_register_name(&dest))));
    }
    if matches!(mnemonic, "fmla"|"fmls") && operands.len() >= 3 {
        let previous = get(0, values);
        let value = format!("fused_multiply_accumulate({previous}, {}, {}, {})", get(1, values), get(2, values), if mnemonic == "fmla" { "add" } else { "subtract" });
        set_native_register(values, &dest, value.clone());
        return Some((None, format!("{} = {value};", native_register_name(&dest))));
    }
    if matches!(mnemonic, "fabs"|"fneg") && operands.len() >= 2 {
        let operation = if mnemonic == "fabs" { "absolute_value" } else { "negate_float" };
        let value = format!("{operation}({})", get(1, values));
        set_native_register(values, &dest, value.clone());
        return Some((None, format!("{} = {value};", native_register_name(&dest))));
    }
    if mnemonic == "ld4" && operands.len() >= 2 {
        let mut registers = split_native_operands(dest.as_str());
        if registers.len() == 1 {
            if let Some((first, last)) = registers[0].split_once('-') {
                let parse_number = |value: &str| value.trim().split('.').next()?.strip_prefix('v')?.parse::<u8>().ok();
                if let (Some(start), Some(end)) = (parse_number(first), parse_number(last)) {
                    registers = (start..=end).map(|number| format!("v{number}{}", first.trim().split_once('.').map(|(_, rest)| format!(".{rest}")).unwrap_or_default())).collect();
                }
            }
        }
        if registers.is_empty() { return None; }
        let memory = native_memory_expression(&operands[1], values);
        let count = registers.len();
        let mut lines = Vec::new();
        for (lane, register) in registers.iter().enumerate() {
            let value = format!("load_interleaved_vector_element({memory}, {count}, {lane})");
            set_native_register(values, register, value.clone());
            lines.push(format!("{} = {value};", native_register_name(register)));
        }
        if operands.len() >= 3 {
            let base = operands[1].trim().trim_start_matches('[').split(|ch: char| ch == ']' || ch == ',' || ch.is_whitespace()).next().unwrap_or("");
            let offset = get(2, values);
            if !base.is_empty() {
                let old = native_operand(&[base.to_owned()], 0, values);
                let advanced = format!("({old} + {offset})");
                set_native_register(values, base, advanced.clone());
                lines.push(format!("{} = {advanced};", native_register_name(base)));
            }
        }
        return Some((None, lines.join(" ")));
    }
    if matches!(mnemonic, "adc"|"adcs"|"sbc"|"sbcs") && operands.len() >= 3 {
        let carry = if mnemonic.starts_with('a') { "condition_carry" } else { "!condition_carry" };
        let operator = if mnemonic.starts_with('a') { "+" } else { "-" };
        let value = format!("({} {operator} {} {operator} {carry})", get(1, values), get(2, values));
        set_native_register(values, &dest, value.clone());
        return Some((None, format!("{} = {value};", native_register_name(&dest))));
    }
    if mnemonic == "dup" && operands.len() >= 2 {
        let value = format!("vector_splat({})", get(1, values));
        set_native_register(values, &dest, value.clone());
        return Some((None, format!("{} = {value};", native_register_name(&dest))));
    }
    if matches!(mnemonic, "umov"|"smov") && operands.len() >= 2 {
        let operation = if mnemonic == "umov" { "extract_vector_lane_unsigned" } else { "extract_vector_lane_signed" };
        let value = format!("{operation}({})", get(1, values));
        set_native_register(values, &dest, value.clone());
        return Some((None, format!("{} = {value};", native_register_name(&dest))));
    }
    if mnemonic == "ins" && operands.len() >= 2 {
        let value = format!("insert_vector_lane({}, {})", get(0, values), get(1, values));
        set_native_register(values, &dest, value.clone());
        return Some((None, format!("{} = {value};", native_register_name(&dest))));
    }
    if mnemonic == "cmeq" && operands.len() >= 3 {
        let value = if operands[2].trim() == "#0" { format!("vector_equal_to_zero({})", get(1, values)) }
            else { format!("vector_equal({}, {})", get(1, values), get(2, values)) };
        set_native_register(values, &dest, value.clone());
        return Some((None, format!("{} = {value};", native_register_name(&dest))));
    }
    if mnemonic == "fcsel" && operands.len() >= 4 {
        let condition = native_condition_code(&operands[3], comparison, values);
        let value = format!("{condition} ? {} : {}", get(1, values), get(2, values));
        set_native_register(values, &dest, value.clone());
        return Some((None, format!("{} = {value};", native_register_name(&dest))));
    }
    if matches!(mnemonic, "and"|"orr") && dest.starts_with('v') && operands.len() >= 3 {
        let op = if mnemonic == "and" { "&" } else { "|" };
        let value = format!("({} {op} {})", get(1, values), get(2, values));
        set_native_register(values, &dest, value.clone());
        return Some((None, format!("{} = {value};", native_register_name(&dest))));
    }
    if mnemonic == "ld1r" && operands.len() >= 2 {
        let value = format!("vector_splat(load_element({}))", native_memory_expression(&operands[1], values));
        set_native_register(values, &dest, value.clone());
        return Some((None, format!("{} = {value};", native_register_name(&dest))));
    }
    if mnemonic == "ushr" && operands.len() >= 3 {
        let value = format!("shift_right_unsigned_vector({}, {})", get(1, values), get(2, values));
        set_native_register(values, &dest, value.clone());
        return Some((None, format!("{} = {value};", native_register_name(&dest))));
    }
    if mnemonic == "clz" && operands.len() >= 2 {
        let value = if dest.starts_with('v') { format!("count_leading_zeros_per_lane({})", get(1, values)) } else { format!("count_leading_zeros({})", get(1, values)) };
        set_native_register(values, &dest, value.clone());
        return Some((None, format!("{} = {value};", native_register_name(&dest))));
    }
    if mnemonic == "rbit" && operands.len() >= 2 {
        let value = if dest.starts_with('v') { format!("reverse_bits_per_lane({})", get(1, values)) } else { format!("reverse_bits({})", get(1, values)) };
        set_native_register(values, &dest, value.clone());
        return Some((None, format!("{} = {value};", native_register_name(&dest))));
    }
    if mnemonic == "clrex" { return Some((None, "clear_exclusive_monitor();".into())); }
    if matches!(mnemonic, "rev"|"rev16"|"rev32") && operands.len() >= 2 {
        if dest.starts_with('v') {
            let group_width = match mnemonic { "rev16" => 16, "rev32" => 32, _ => 64 };
            let value = format!("reverse_elements_per_group({}, {group_width})", get(1, values));
            set_native_register(values, &dest, value.clone());
            return Some((None, format!("{} = {value};", native_register_name(&dest))));
        }
        let register_width = if dest.starts_with('w') { 32 } else { 64 };
        let group_width = match mnemonic { "rev16" => 16, "rev32" => 32, _ => register_width };
        let value = format!("reverse_bytes({}, {group_width}, {register_width})", get(1, values));
        set_native_register(values, &dest, value.clone());
        return Some((None, format!("{} = {value};", native_register_name(&dest))));
    }
    if mnemonic == "mneg" && operands.len() >= 3 {
        let value = format!("-({} * {})", get(1, values), get(2, values));
        set_native_register(values, &dest, value.clone());
        return Some((None, format!("{} = {value};", native_register_name(&dest))));
    }
    if matches!(mnemonic, "umull"|"smull") && operands.len() >= 3 {
        if dest.starts_with('v') {
            let signedness = if mnemonic == "smull" { "signed" } else { "unsigned" };
            let value = format!("widening_multiply_{signedness}({}, {})", get(1, values), get(2, values));
            set_native_register(values, &dest, value.clone());
            return Some((None, format!("{} = {value};", native_register_name(&dest))));
        }
        let (narrow, wide) = if mnemonic == "smull" { ("int32", "int64") } else { ("uint32", "uint64") };
        let value = format!("((({} as {narrow}) as {wide}) * (({} as {narrow}) as {wide}))", get(1, values), get(2, values));
        set_native_register(values, &dest, value.clone());
        return Some((None, format!("{} = {value};", native_register_name(&dest))));
    }
    if mnemonic == "fcvt" && operands.len() >= 2 {
        let width = |register: &str| match register.trim().to_ascii_lowercase().chars().next() { Some('s') => 32, Some('d') => 64, _ => 0 };
        let source_width = width(&operands[1]);
        let destination_width = width(&dest);
        if source_width == 0 || destination_width == 0 { return None; }
        let value = format!("float_convert({}, {source_width}, {destination_width})", get(1, values));
        set_native_register(values, &dest, value.clone());
        return Some((None, format!("{} = {value};", native_register_name(&dest))));
    }
    if matches!(mnemonic, "dmb"|"dsb"|"isb") { return Some((None, format!("memory_barrier(\"{}\");", mnemonic))); }
    if matches!(mnemonic, "paciasp"|"pacibsp"|"autiasp"|"autibsp") { return Some((None, format!("pointer_authentication(\"{}\");", mnemonic))); }
    if matches!(mnemonic, "sub"|"add") && operands.first().is_some_and(|value| matches!(value.as_str(), "sp"|"rsp"|"x29"|"rbp")) && operands.get(1).is_some_and(|value| value == operands.first().unwrap_or(&String::new())) { return Some((None, String::new())); }
    if matches!(mnemonic, "stp"|"ldp"|"push"|"pop"|"leave") && operands.iter().any(|value| value.contains("[sp") || value.contains("[x29") || value.contains("[rbp") || value == "sp" || value == "rsp" || matches!(value.as_str(), "rbp"|"ebp"|"rsi"|"esi"|"rdi"|"edi"|"rbx"|"ebx"|"r12"|"r13"|"r14"|"r15")) { return Some((None, String::new())); }
    if mnemonic == "movk" && operands.len() >= 2 {
        let shift = operands.get(2).and_then(|value| value.split_whitespace().last()).unwrap_or("#0").trim_start_matches('#');
        let value = format!("(({} & ~(0xffff << {shift})) | (({} & 0xffff) << {shift}))", get(0, values), get(1, values));
        set_native_register(values, &dest, value.clone());
        return Some((None, format!("{} = {value};", native_register_name(&dest))));
    }
    if matches!(mnemonic, "uxtb"|"uxth"|"uxtw"|"sxtb"|"sxth"|"sxtw") && operands.len() >= 2 {
        let ty = match mnemonic { "uxtb"=>"uint8", "uxth"=>"uint16", "uxtw"=>"uint32", "sxtb"=>"int8", "sxth"=>"int16", _=>"int32" };
        let value = format!("({ty}){}", get(1, values));
        set_native_register(values, &dest, value.clone());
        return Some((None, format!("{} = {value};", native_register_name(&dest))));
    }
    if matches!(mnemonic, "csinc"|"csinv"|"csneg") && operands.len() >= 4 {
        let condition = native_condition_code(&operands[3], comparison, values);
        let when_true = get(1, values);
        let other = get(2, values);
        let when_false = match mnemonic { "csinc"=>format!("{other} + 1"), "csinv"=>format!("~({other})"), _=>format!("-({other})") };
        let value = format!("{condition} ? {when_true} : {when_false}");
        set_native_register(values, &dest, value.clone());
        return Some((None, format!("{} = {value};", native_register_name(&dest))));
    }
    if matches!(mnemonic, "cinc"|"cneg") && operands.len() >= 3 {
        let condition = native_condition_code(&operands[2], comparison, values);
        let source = get(1, values);
        let changed = if mnemonic == "cinc" { format!("{source} + 1") } else { format!("-({source})") };
        let value = format!("{condition} ? {changed} : {source}");
        set_native_register(values, &dest, value.clone());
        return Some((None, format!("{} = {value};", native_register_name(&dest))));
    }
    if matches!(mnemonic, "mov"|"movabs"|"movs"|"movz"|"movn"|"movzx"|"movsx"|"movsxd"|"fmov"|"csel"|"cset"|"csetm") && operands.len() >= 2 {
        if let Some(local) = native_memory_name(&operands[0], values) {
            let value = get(1, values);
            values.stack.insert(operands[0].clone(), value.clone());
            return Some((Some(local.clone()), format!("{local} = {value};")));
        }
        if operands[1].contains('[') {
            let value = native_memory_name(&operands[1], values).unwrap_or_else(|| format!("load({})", operands[1]));
            set_native_register(values, &dest, value.clone());
            return Some((None, format!("{} = {value};", native_register_name(&dest))));
        }
        let condition_index = if matches!(mnemonic, "cset"|"csetm") { 1 } else { 2 };
        let condition = operands.get(condition_index).map(|value| native_condition_code(value, comparison, values)).unwrap_or_else(|| "condition_flags".into());
        let shift = operands.get(2).and_then(|value| value.split_whitespace().last()).unwrap_or("#0").trim_start_matches('#');
        let immediate = get(1, values);
        let value = if mnemonic == "csel" && operands.len() >= 4 { format!("{} ? {} : {}", native_condition_code(&operands[3], comparison, values), get(1, values), get(2, values)) }
            else if mnemonic == "cset" { format!("{condition} ? 1 : 0") }
            else if mnemonic == "csetm" { format!("{condition} ? all_ones : 0") }
            else if mnemonic == "movz" { format!("({immediate} << {shift})") }
            else if mnemonic == "movn" { format!("~({immediate} << {shift})") }
            else { immediate };
        if dest == "xzr" || dest == "wzr" { return Some((None, String::new())); }
        set_native_register(values, &dest, value.clone());
        return Some((None, format!("{} = {value};", native_register_name(&dest))));
    }
    if matches!(mnemonic, "lea"|"adr"|"adrp") && operands.len() >= 2 {
        let value = native_memory_name(&operands[1], values).map(|name| format!("&{name}")).unwrap_or_else(|| format!("address_of({})", operands[1])); set_native_register(values, &dest, value.clone()); return Some((None, format!("{} = {value};", native_register_name(&dest))));
    }
    if matches!(mnemonic, "ldr"|"ldrb"|"ldrh"|"ldrsb"|"ldrsh"|"ldrsw"|"ldur"|"ldurb"|"ldurh"|"ldursb"|"ldursh"|"ldnp"|"ldar"|"ldarb"|"ldarh"|"ldaxr"|"ldxr"|"ldaxrb"|"ldxrb"|"ldaxrh"|"ldxrh"|"movq"|"movl"|"movw"|"movb") && operands.len() >= 2 {
        let source = &operands[1];
        let memory = native_memory_expression(source, values);
        let exclusive = matches!(mnemonic, "ldaxr"|"ldxr"|"ldaxrb"|"ldxrb"|"ldaxrh"|"ldxrh");
        let width = if mnemonic.ends_with('b') { 8 } else if mnemonic.ends_with('h') { 16 } else if dest.starts_with('w') { 32 } else if dest.starts_with('v') { 128 } else { 64 };
        let value = if exclusive { format!("load_exclusive({memory}, {width}, {})", if mnemonic.starts_with("ldax") { "acquire" } else { "relaxed" }) }
            else if let Some(local) = native_memory_name(source, values) { local } else { format!("load({memory})") };
        let value = match mnemonic { "ldrsb"|"ldursb"=>format!("sign_extend({value}, 8)"), "ldrsh"|"ldursh"=>format!("sign_extend({value}, 16)"), "ldrsw"=>format!("sign_extend({value}, 32)"), _=>value };
        if let Some(local) = native_memory_name(source, values) { set_native_register(values, &dest, value.clone()); return Some((Some(local), format!("{} = {value};", native_register_name(&dest)))); }
        set_native_register(values, &dest, value.clone()); return Some((None, format!("{} = {value};", native_register_name(&dest))));
    }
    if matches!(mnemonic, "stlxr"|"stxr"|"stlxrb"|"stxrb"|"stlxrh"|"stxrh") && operands.len() >= 3 {
        let source = get(1, values);
        let memory = native_memory_expression(&operands[2], values);
        let width = if mnemonic.ends_with('b') { 8 } else if mnemonic.ends_with('h') { 16 } else { 64 };
        let value = format!("store_exclusive({memory}, {source}, {width}, {})", if mnemonic.starts_with("stl") { "release" } else { "relaxed" });
        set_native_register(values, &dest, value.clone());
        return Some((None, format!("{} = {value};", native_register_name(&dest))));
    }
    if matches!(mnemonic, "str"|"strb"|"strh"|"stur"|"sturb"|"sturh"|"stnp"|"stlr"|"stlrb"|"stlrh") && operands.len() >= 2 {
        let value = get(0, values);
        if let Some(local) = native_memory_name(&operands[1], values) { values.stack.insert(operands[1].clone(), value.clone()); return Some((Some(local.clone()), format!("{local} = {value};"))); }
        return Some((None, format!("store({}, {value});", native_memory_expression(&operands[1], values))));
    }
    if matches!(mnemonic, "add"|"adds"|"sub"|"subs"|"and"|"ands"|"bic"|"bics"|"orn"|"orr"|"or"|"eor"|"xor"|"mul"|"imul"|"madd"|"msub"|"umaddl"|"smaddl"|"umsubl"|"smsubl"|"umulh"|"smulh"|"sdiv"|"udiv"|"div"|"lsl"|"lsr"|"asr"|"ushr"|"shl"|"shr"|"sar") && operands.len() >= 2 {
        let left = get(1, values); let right = if operands.len() > 2 { get(2, values) } else { get(0, values) };
        let op = match mnemonic { "add"|"adds"=>"+", "sub"|"subs"=>"-", "and"|"ands"|"bic"|"bics"=>"&", "orn"|"orr"|"or"=>"|", "eor"|"xor"=>"^", "mul"|"imul"|"madd"|"msub"=>"*", "umaddl"|"smaddl"|"umsubl"|"smsubl"=>"*", "umulh"|"smulh"=>"high-multiply", "sdiv"|"udiv"|"div"=>"/", "lsl"|"shl"=>"<<", "lsr"|"shr"|"ushr"=>">>", "asr"|"sar"=>">>>", _=>"?" };
        let stack_base = operands.get(1).map(|value| value.trim().to_ascii_lowercase()).is_some_and(|value| matches!(value.as_str(), "sp"|"wsp"|"rsp"|"x29"|"w29"|"rbp"|"ebp"));
        let destination_stack = matches!(dest.as_str(), "sp"|"wsp"|"rsp"|"x29"|"w29"|"rbp"|"ebp");
        let expression = if destination_stack && stack_base && matches!(mnemonic, "add"|"sub") {
            let offset = operands.get(2).map(|value| value.trim().trim_start_matches('#')).unwrap_or("0");
            format!("&local_{}", offset.trim_start_matches('+').trim_start_matches('-').trim_start_matches("0x"))
        } else if matches!(mnemonic, "bic"|"bics") { format!("{left} & ~({right})") }
        else if mnemonic == "orn" { format!("{left} | ~({right})") }
        else if matches!(mnemonic, "madd"|"msub") && operands.len() >= 4 { format!("({left} * {right}) {} {}", if mnemonic == "madd" { "+" } else { "-" }, get(3, values)) }
        else if matches!(mnemonic, "umaddl"|"smaddl"|"umsubl"|"smsubl") && operands.len() >= 4 {
            let (narrow, wide) = if mnemonic.starts_with('s') { ("int32", "int64") } else { ("uint32", "uint64") };
            format!("(((({} as {narrow}) as {wide}) * (({} as {narrow}) as {wide})) {} {})", get(1, values), get(2, values), if mnemonic.ends_with("subl") { "-" } else { "+" }, get(3, values))
        }
        else if matches!(mnemonic, "umulh"|"smulh") && operands.len() >= 3 { format!("((({} as {}128) * ({} as {}128)) >> 64)", get(1, values), if mnemonic == "smulh" { "i" } else { "u" }, get(2, values), if mnemonic == "smulh" { "i" } else { "u" }) }
        else { format!("{left} {op} {right}") };
        if dest == "xzr" || dest == "wzr" { return Some((None, String::new())); }
        set_native_register(values, &dest, expression.clone());
        if matches!(dest.as_str(), "x29"|"w29"|"rbp"|"ebp") && stack_base && matches!(mnemonic, "add"|"adds") { return Some((None, String::new())); }
        let local = expression.strip_prefix("&local_").filter(|offset| !offset.is_empty() && offset.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')).map(|offset| format!("local_{offset}"));
        return Some((local, format!("{} = {expression};", native_register_name(&dest))));
    }
    if matches!(mnemonic, "inc"|"dec"|"neg"|"not"|"mvn") && !operands.is_empty() {
        let source_index = if operands.len() >= 2 && matches!(mnemonic, "neg"|"mvn") { 1 } else { 0 };
        let source = get(source_index, values); let expression = match mnemonic { "inc"=>format!("{source} + 1"), "dec"=>format!("{source} - 1"), "neg"=>format!("-({source})"), _=>format!("~({source})") };
        set_native_register(values, &dest, expression.clone()); return Some((None, format!("{} = {expression};", native_register_name(&dest))));
    }
    if matches!(mnemonic, "ubfx"|"sbfx") && operands.len() >= 4 {
        let extracted = format!("(({} >> {}) & ((1 << {}) - 1))", get(1, values), get(2, values), get(3, values));
        let value = if mnemonic == "ubfx" { extracted } else { format!("sign_extend({extracted}, {})", get(3, values)) };
        set_native_register(values, &dest, value.clone());
        return Some((None, format!("{} = {value};", native_register_name(&dest))));
    }
    if mnemonic == "bfxil" && operands.len() >= 4 {
        let shift = get(2, values);
        let width = get(3, values);
        let mask = format!("((1 << {width}) - 1)");
        let value = format!("(({} & ~{mask}) | (({} >> {shift}) & {mask}))", get(0, values), get(1, values));
        set_native_register(values, &dest, value.clone());
        return Some((None, format!("{} = {value};", native_register_name(&dest))));
    }
    if matches!(mnemonic, "ubfiz"|"sbfiz") && operands.len() >= 4 {
        let shift = get(2, values);
        let width = get(3, values);
        let mask = format!("((1 << {width}) - 1)");
        let bits = format!("({} & {mask})", get(1, values));
        let value = if mnemonic == "sbfiz" { format!("(sign_extend({bits}, {width}) << {shift})") } else { format!("({bits} << {shift})") };
        set_native_register(values, &dest, value.clone());
        return Some((None, format!("{} = {value};", native_register_name(&dest))));
    }
    if mnemonic == "bfi" && operands.len() >= 4 {
        let shift = get(2, values);
        let width = get(3, values);
        let mask = format!("(((1 << {width}) - 1) << {shift})");
        let value = format!("(({} & ~{mask}) | (({} << {shift}) & {mask}))", get(0, values), get(1, values));
        set_native_register(values, &dest, value.clone());
        return Some((None, format!("{} = {value};", native_register_name(&dest))));
    }
    if mnemonic == "bfc" && operands.len() >= 3 {
        let shift = get(1, values);
        let width = get(2, values);
        let mask = format!("(((1 << {width}) - 1) << {shift})");
        let value = format!("({} & ~{mask})", get(0, values));
        set_native_register(values, &dest, value.clone());
        return Some((None, format!("{} = {value};", native_register_name(&dest))));
    }
    if matches!(mnemonic, "stp"|"ldp") && operands.len() >= 3 {
        return Some((None, format!("{}({}, {});", if mnemonic == "stp" { "store_pair" } else { "load_pair" }, operands[2], operands[0])));
    }
    if matches!(mnemonic, "svc"|"swi") { return Some((None, format!("system_service({});", operands.join(", ")))); }
    if matches!(mnemonic, "syscall"|"sysenter"|"int"|"int3") { return Some((None, format!("software_interrupt({});", operands.join(", ")))); }
    if mnemonic.starts_with("set") && !operands.is_empty() { let value = format!("condition_{}", mnemonic.trim_start_matches("set")); set_native_register(values, &dest, value.clone()); return Some((None, format!("{} = {value};", native_register_name(&dest)))); }
    if mnemonic.starts_with("cmov") && operands.len() >= 2 { let value = format!("condition_{} ? {} : {}", mnemonic.trim_start_matches("cmov"), get(1, values), get(0, values)); set_native_register(values, &dest, value.clone()); return Some((None, format!("{} = {value};", native_register_name(&dest)))); }
    None
}

fn set_native_register(values: &mut NativeValues, register: &str, value: String) {
    if register.is_empty() { return; }
    let aliases = native_register_aliases(register);
    if let Some(index) = values.argument_registers.iter().position(|argument| aliases.iter().any(|alias| alias == argument)) { values.written_arguments.insert(index); }
    for alias in aliases { values.defined_registers.insert(alias.clone()); values.registers.insert(alias, value.clone()); }
}

fn native_register_name(register: &str) -> String {
    if let Some(number) = register.strip_prefix('w') { format!("x{number}") } else { register.to_owned() }
}

fn collect_native_locals(statement: &str, names: &mut std::collections::BTreeSet<String>) {
    let mut rest = statement;
    while let Some(index) = rest.find("local_") {
        let start = index;
        let suffix = &rest[start + 6..];
        let length = suffix.bytes().take_while(|byte| byte.is_ascii_alphanumeric() || *byte == b'_').count();
        if length > 0 { names.insert(format!("local_{}", &suffix[..length])); }
        rest = &suffix[length..];
    }
}

pub fn native_identity(project: &Project, address: &str) -> Result<(String, Option<String>, Json), String> {
    let info = crate::procedures::call("procedure_info", &object(vec![
        ("procedure", text(address)),
        ("document", text(project.path.as_str())),
    ]))?;
    let canonical = super::get(&info, "entrypoint").text().or_else(|_| super::get(&info, "address").text()).map_err(|_| "Native procedure identity omitted its canonical address".to_string())?.to_owned();
    // An exact PDB address match wins first; only a mid-function address
    // falls back to the containing function.
    let pdb_name = native_address_number(&canonical).and_then(|value| project.pdb_layout.as_ref()
        .and_then(|layout| layout.function_at(value).or_else(|| layout.function_containing(value))))
        .map(|function| function.name.clone());
    let name = pdb_name.or_else(|| super::get(&info, "name").text().ok().map(str::to_owned));
    Ok((canonical, name, super::get(&info, "body").clone()))
}

fn native_address_number(value: &str) -> Option<u64> {
    let (_, last) = value.rsplit_once(':').unwrap_or(("", value));
    let hex = last.strip_prefix("0x").or_else(|| last.strip_prefix("0X"))?;
    u64::from_str_radix(hex, 16).ok()
}

pub fn item_identity(project: &Project, address: &str) -> Result<(String, Option<String>, Json), String> {
    match project.kind {
        ProjectKind::Native => native_identity(project, address),
        ProjectKind::Dex => {
            let image = read_dex(project)?;
            let method = find_method(&image, address).ok_or_else(|| format!("Method {address} was not found in the DEX input"))?;
            let owner = image.classes.iter().find(|class| class.methods.iter().any(|item| std::ptr::eq(item, method))).ok_or("DEX method owner was not found")?;
            let canonical = format!("{}->{}{}", owner.descriptor, method.name, method.descriptor);
            Ok((canonical, Some(method.name.clone()), Json::Null))
        }
        ProjectKind::Apk => {
            let (owner, name, desc) = parse_method_selector(address)?;
            let class_name = crate::dex_model::dotted_from_descriptor(&owner).unwrap_or_else(|| owner.clone());
            let reply = crate::apk::call("inspect_android_class", &object(vec![
                ("path", text(project.path.as_str())), ("class_name", text(class_name.as_str())),
            ]))?;
            let class = super::get(&reply, "normalized_result");
            let methods = super::get(class, "methods").array().map_err(|_| "Class inspection omitted its methods".to_string())?;
            let selected = methods.iter().find(|method| {
                super::get(method, "name").text().ok() == Some(name.as_str()) && desc.as_deref().map(|descriptor| super::get(method, "dex_descriptor").text().ok().is_some_and(|value| value.ends_with(descriptor))).unwrap_or(true)
            }).ok_or_else(|| format!("Method {address} was not found"))?;
            let descriptor = super::required_text(selected, "dex_descriptor")?;
            Ok((format!("{owner}->{name}{descriptor}"), Some(name), Json::Null))
        }
        ProjectKind::Jdb2 => Err("The JDB2 container has no decoded unit identities yet".into()),
    }
}

fn render_class(class: &crate::dex_model::Class) -> Result<String, String> {
    let mut out = String::new();
    if let Some((package, _)) = class.dotted.rsplit_once('.') { out.push_str(&format!("package {package};\n\n")); }
    let mods = class_modifiers(class.access);
    if !mods.is_empty() { out.push_str(&mods); out.push(' '); }
    let short = class.dotted.rsplit('.').next().unwrap_or(&class.dotted);
    out.push_str(&format!("class {short}"));
    if let Some(parent) = &class.superclass {
        if parent != "Ljava/lang/Object;" { out.push_str(&format!(" extends {}", crate::dex_model::java_type(parent))); }
    }
    if !class.interfaces.is_empty() { out.push_str(" implements "); out.push_str(&class.interfaces.iter().map(|name| crate::dex_model::java_type(name)).collect::<Vec<_>>().join(", ")); }
    out.push_str(" {\n");
    for field in &class.fields {
        let flags = member_modifiers(field.access);
        out.push_str("    "); if !flags.is_empty() { out.push_str(&flags); out.push(' '); }
        out.push_str(&format!("{} {}", field.java_type, field.name));
        if let Some(value) = &field.value { out.push_str(&format!(" = {}", static_value(value))); }
        out.push_str(";\n");
    }
    if !class.fields.is_empty() && !class.methods.is_empty() { out.push('\n'); }
    for method in &class.methods {
        let rendered = render_method(class, method)?;
        out.push_str(&indent(&rendered, 4));
        out.push('\n');
    }
    out.push_str("}\n");
    Ok(out)
}

fn render_method(owner: &crate::dex_model::Class, method: &crate::dex_model::Method) -> Result<String, String> {
    let mut out = String::new();
    let flags = member_modifiers(method.access);
    if !flags.is_empty() { out.push_str(&flags); out.push(' '); }
    let signature = if method.constructor { format!("{}{}", owner.dotted.rsplit('.').next().unwrap_or(&owner.dotted), method.signature.split_once('(').map(|(_, rest)| format!("({rest}")).unwrap_or_else(|| "()".into())) } else { method.signature.clone() };
    if method.access & (0x100 | 0x400) != 0 { return Ok(format!("{out}{signature};\n")); }
    if let Some(reason) = &method.unavailable { return Err(format!("Method {}.{} body unavailable: {reason}", owner.dotted, method.name)); }
    let body = translate_method_complete(method)?;
    if body.is_empty() { return Err(format!("Method {}.{} produced no body instructions", owner.dotted, method.name)); }
    out.push_str(&format!("{signature} {{\n{}\n}}\n", indent(&body, 4)));
    Ok(out)
}

#[derive(Clone)]
struct CompleteSmaliLine {
    pc: Option<i64>,
    text: String,
    aliases: std::collections::BTreeMap<String, String>,
}

#[derive(Clone)]
enum CompleteSmaliPayload {
    Packed { first: i32, offsets: Vec<i32> },
    Sparse { pairs: Vec<(i32, i32)> },
    Array { width: u32, values: Vec<String> },
}

fn translate_method_complete(method: &crate::dex_model::Method) -> Result<String, String> {
    let body = translate_smali_complete(&method.smali)?;
    let Some(registers) = method.registers else { return Ok(structure_dex_flow(&body)) };
    let incoming = usize::from(method.ins_words.unwrap_or(0));
    if incoming > usize::from(registers) { return Ok(structure_dex_flow(&body)); }
    let mut cursor = usize::from(registers) - incoming;
    let mut aliases = std::collections::BTreeMap::<usize, String>::new();
    if method.access & 0x8 == 0 && cursor < usize::from(registers) {
        aliases.insert(cursor, "this".into());
        cursor += 1;
    }
    let descriptor = method.descriptor.split_once('(').map(|(_, tail)| tail).unwrap_or("");
    for (index, ty) in descriptor_params(&format!("({descriptor}" )).into_iter().enumerate() {
        if cursor < usize::from(registers) { aliases.insert(cursor, format!("arg{index}")); }
        cursor += if matches!(ty.as_str(), "J" | "D") { 2 } else { 1 };
    }
    Ok(structure_dex_flow(&remap_dex_registers(&body, &aliases)))
}

fn remap_dex_registers(body: &str, aliases: &std::collections::BTreeMap<usize, String>) -> String {
    let aliases = aliases.iter().map(|(index, name)| (format!("v{index}"), name.clone())).collect();
    remap_dex_register_tokens(body, &aliases)
}

fn remap_dex_register_tokens(body: &str, aliases: &std::collections::BTreeMap<String, String>) -> String {
    let mut out = String::with_capacity(body.len());
    let mut at = 0usize;
    let mut quoted = false;
    let mut escaped = false;
    while at < body.len() {
        let byte = body.as_bytes()[at];
        if quoted {
            let character = body[at..].chars().next().unwrap_or('\0');
            out.push(character);
            at += character.len_utf8();
            if escaped { escaped = false; }
            else if character == '\\' { escaped = true; }
            else if character == '"' { quoted = false; }
            continue;
        }
        if byte == b'"' {
            quoted = true;
            out.push('"');
            at += 1;
            continue;
        }
        let boundary = at == 0 || !(body.as_bytes()[at - 1].is_ascii_alphanumeric() || matches!(body.as_bytes()[at - 1], b'_' | b'$'));
        if boundary && matches!(byte, b'v' | b'p') {
            let mut end = at + 1;
            while end < body.len() && body.as_bytes()[end].is_ascii_digit() { end += 1; }
            if end > at + 1 {
                let register = &body[at..end];
                if let Some(alias) = aliases.get(register) {
                    out.push_str(alias);
                    at = end;
                    continue;
                }
            }
        }
        let character = body[at..].chars().next().unwrap_or('\0');
        out.push(character);
        at += character.len_utf8();
    }
    out
}

fn translate_smali_complete(text: &str) -> Result<String, String> {
    let mut lines = Vec::<CompleteSmaliLine>::new();
    let mut payloads = std::collections::BTreeMap::<i64, CompleteSmaliPayload>::new();
    let mut active_locals = std::collections::BTreeMap::<String, String>::new();
    let mut previous_locals = std::collections::BTreeMap::<String, String>::new();
    let mut local_types = std::collections::BTreeMap::<String, String>::new();
    let mut used_local_names = std::collections::BTreeSet::<String>::new();
    let mut current_pc = None;
    let mut annotation_depth = 0usize;
    let mut input = text.lines().peekable();
    while let Some(raw) = input.next() {
        let line = raw.trim();
        if line.is_empty() { continue; }
        if annotation_depth > 0 {
            if line.starts_with(".annotation") || line.starts_with(".subannotation") { annotation_depth += 1; }
            else if line.starts_with(".end annotation") || line.starts_with(".end subannotation") { annotation_depth -= 1; }
            continue;
        }
        if line.starts_with(".annotation") || line.starts_with(".subannotation") { annotation_depth = 1; continue; }
        if let Some(comment) = line.strip_prefix('#') {
            if let Ok(pc) = i64::from_str_radix(comment.trim(), 16) { current_pc = Some(pc); }
            continue;
        }
        if line.starts_with(".packed-switch") || line.starts_with(".sparse-switch") || line.starts_with(".array-data") {
            let payload_pc = current_pc;
            let kind = if line.starts_with(".packed-switch") { "packed" } else if line.starts_with(".sparse-switch") { "sparse" } else { "array" };
            let width = if kind == "array" { line.split_whitespace().nth(1).and_then(|value| value.parse::<u32>().ok()).unwrap_or(1) } else { 0 };
            let first = if kind == "packed" { line.split_whitespace().nth(1).and_then(parse_dex_integer).and_then(|value| i32::try_from(value).ok()).unwrap_or(0) } else { 0 };
            let mut entries = Vec::new();
            while let Some(item) = input.next() {
                let item = item.trim();
                if item.starts_with(".end ") { break; }
                if !item.is_empty() && !item.starts_with('#') { entries.push(item.to_owned()); }
            }
            if let Some(pc) = payload_pc {
                let payload = match kind {
                    "packed" => CompleteSmaliPayload::Packed { first, offsets: entries.iter().filter_map(|value| parse_dex_integer(value).and_then(|n| i32::try_from(n).ok())).collect() },
                    "sparse" => CompleteSmaliPayload::Sparse { pairs: entries.iter().filter_map(|value| { let (key, target) = value.split_once("->")?; Some((i32::try_from(parse_dex_integer(key.trim())?).ok()?, i32::try_from(parse_dex_integer(target.trim())?).ok()?)) }).collect() },
                    _ => CompleteSmaliPayload::Array { width, values: entries },
                };
                payloads.insert(pc, payload);
            }
            current_pc = None;
            continue;
        }
        if let Some((register, name, descriptor)) = parse_smali_local(line) {
            let name = unique_dex_local_name(&name, &mut used_local_names);
            active_locals.insert(register.clone(), name.clone());
            previous_locals.insert(register, name.clone());
            local_types.insert(name, descriptor);
            continue;
        }
        if let Some(register) = line.strip_prefix(".end local ").map(str::trim).and_then(first_register_token) {
            active_locals.remove(register);
            continue;
        }
        if let Some(register) = line.strip_prefix(".restart local ").map(str::trim).and_then(first_register_token) {
            if let Some(name) = previous_locals.get(register) { active_locals.insert(register.to_owned(), name.clone()); }
            continue;
        }
        if line.starts_with(".method ") || line.starts_with(".registers") || line.starts_with(".locals") || line.starts_with(".line") || line.starts_with(".param") || line.starts_with(".parameter") || line.starts_with(".local") || line.starts_with(".restart local") || line.starts_with(".end local") || line.starts_with(".prologue") || line.starts_with(".epilogue") || line.starts_with(".source") || line.starts_with(".end ") { continue; }
        let aliases = active_locals.clone();
        lines.push(CompleteSmaliLine { pc: current_pc, text: line.to_owned(), aliases });
        current_pc = None;
    }

    let mut switch_tables = std::collections::BTreeMap::<i64, (i64, String)>::new();
    let mut targets = std::collections::BTreeSet::<i64>::new();
    for line in &lines {
        let Some(pc) = line.pc else { continue };
        let (opcode, operands) = split_dex_instruction(&line.text);
        let values = split_dex_operands(operands);
        if matches!(opcode, "packed-switch" | "sparse-switch") && values.len() >= 2 {
            if let Some(offset) = values.last().and_then(|value| parse_dex_integer(value)) { switch_tables.insert(pc.saturating_add(offset), (pc, values[0].to_owned())); }
        }
        if opcode.starts_with("if-") || opcode.starts_with("goto") {
            if let Some(offset) = values.last().and_then(|value| parse_dex_integer(value)) { targets.insert(pc.saturating_add(offset)); }
        }
    }
    for (payload_pc, payload) in &payloads {
        if let Some((switch_pc, _)) = switch_tables.get(payload_pc) {
            match payload {
                CompleteSmaliPayload::Packed { offsets, .. } => for offset in offsets { targets.insert(switch_pc.saturating_add(i64::from(*offset))); },
                CompleteSmaliPayload::Sparse { pairs } => for (_, offset) in pairs { targets.insert(switch_pc.saturating_add(i64::from(*offset))); },
                CompleteSmaliPayload::Array { .. } => {},
            }
        }
    }

    let mut output = Vec::<String>::new();
    let mut pending_call = None::<String>;
    for line in &lines {
        if let Some(pc) = line.pc { if targets.contains(&pc) { output.push(dex_label(pc)); } }
        let value = remap_dex_register_tokens(line.text.trim(), &line.aliases);
        if value.starts_with(':') { output.push(format!("{}:", value.trim_start_matches(':'))); continue; }
        if value.starts_with(".catch") {
            if let Some(catch) = translate_dex_catch(&value) { output.push(catch); }
            continue;
        }
        let (opcode, operands) = split_dex_instruction(&value);
        if opcode.is_empty() { continue; }
        if opcode.starts_with("move-result") {
            let dest = split_dex_operands(operands).first().copied().unwrap_or("?");
            if let Some(call) = pending_call.take() { output.push(format!("{dest} = {call};")); }
            else { return Err(format!("Decoded operation {opcode} has no preceding value-producing call")); }
            continue;
        }
        if let Some(call) = pending_call.take() { output.push(format!("{call};")); }
        let pc = line.pc;
        if let Some(at) = pc {
            let (op, args) = split_dex_instruction(&value);
            let values = split_dex_operands(args);
            if matches!(op, "packed-switch" | "sparse-switch") && values.len() >= 2 {
                let table_pc = values.last().and_then(|offset| parse_dex_integer(offset)).map(|offset| at.saturating_add(offset));
                let mut block = format!("switch ({}) {{", values[0]);
                if let Some(payload) = table_pc.and_then(|key| payloads.get(&key)) {
                    match payload {
                        CompleteSmaliPayload::Packed { first, offsets } => for (index, offset) in offsets.iter().enumerate() { block.push_str(&format!("\n    case {}: goto {};", first.saturating_add(index as i32), dex_label_ref(at.saturating_add(i64::from(*offset))))); },
                        CompleteSmaliPayload::Sparse { pairs } => for (key, offset) in pairs { block.push_str(&format!("\n    case {key}: goto {};", dex_label_ref(at.saturating_add(i64::from(*offset))))); },
                        CompleteSmaliPayload::Array { .. } => {},
                    }
                }
                block.push_str(&format!("\n    default: goto {};\n}}", dex_label_ref(at.saturating_add(3))));
                output.push(block);
                continue;
            }
            if op == "fill-array-data" && values.len() >= 2 {
                let table_pc = parse_dex_integer(values[1]).map(|offset| at.saturating_add(offset));
                if let Some(CompleteSmaliPayload::Array { width, values: data }) = table_pc.and_then(|key| payloads.get(&key)) {
                    output.push(format!("fillArrayData({}, {width}, [{}]);", values[0], data.join(", ")));
                    continue;
                }
            }
        }
        if let Some((expression, returns_value)) = translate_dex_invoke(opcode, operands) {
            if returns_value { pending_call = Some(expression); } else { output.push(format!("{expression};")); }
            continue;
        }
        let (rendered, expression_result) = translate_dex_instruction(opcode, operands, pc)?;
        if let Some(expression) = rendered { output.push(expression); }
        if expression_result { pending_call = Some("new_array_value()".into()); }
    }
    if let Some(call) = pending_call { output.push(format!("{call};")); }
    let body = output.join("\n");
    if local_types.is_empty() { return Ok(body); }
    let declarations = local_types.iter().map(|(name, descriptor)| {
        format!("{} {name};", java_desc(descriptor))
    }).collect::<Vec<_>>().join("\n");
    if body.is_empty() { Ok(declarations) } else { Ok(format!("{declarations}\n{body}")) }
}

fn parse_smali_local(line: &str) -> Option<(String, String, String)> {
    let rest = line.strip_prefix(".local ")?.trim();
    let (register, declaration) = rest.split_once(',')?;
    let register = first_register_token(register.trim())?.to_owned();
    let quote = declaration.find('"')?;
    let encoded_name = &declaration[quote + 1..];
    let mut escaped = false;
    let mut close = None;
    for (index, character) in encoded_name.char_indices() {
        if escaped { escaped = false; }
        else if character == '\\' { escaped = true; }
        else if character == '"' { close = Some(index); break; }
    }
    let close = close?;
    let name = decode_smali_name(&encoded_name[..close]);
    let descriptor = encoded_name[close + 1..].trim().strip_prefix(':')?
        .split(',').next()?.trim().to_owned();
    if descriptor.is_empty() { return None; }
    Some((register, name, descriptor))
}

fn first_register_token(value: &str) -> Option<&str> {
    let register = value.split_whitespace().next()?;
    (register.starts_with('v') || register.starts_with('p'))
        .then_some(register)
}

fn decode_smali_name(encoded: &str) -> String {
    let mut output = String::new();
    let mut characters = encoded.chars();
    while let Some(character) = characters.next() {
        if character != '\\' { output.push(character); continue; }
        match characters.next() {
            Some('"') => output.push('"'),
            Some('\\') => output.push('\\'),
            Some('n') => output.push('\n'),
            Some('r') => output.push('\r'),
            Some('t') => output.push('\t'),
            Some('u') => {
                let digits = characters.by_ref().take(4).collect::<String>();
                if let Ok(value) = u32::from_str_radix(&digits, 16) {
                    if let Some(decoded) = char::from_u32(value) { output.push(decoded); }
                }
            }
            Some(other) => output.push(other),
            None => output.push('\\'),
        }
    }
    output
}

fn unique_dex_local_name(raw: &str, used: &mut std::collections::BTreeSet<String>) -> String {
    let mut name = raw.chars().map(|character| {
        if character.is_alphanumeric() || matches!(character, '_' | '$') { character } else { '_' }
    }).collect::<String>();
    if name.is_empty() { name.push_str("local"); }
    if name.chars().next().is_some_and(|character| character.is_ascii_digit()) { name.insert(0, '_'); }
    let reserved = matches!(name.as_str(), "this" | "class" | "public" | "private" | "protected" | "static" | "final" | "void" | "int" | "long" | "float" | "double" | "boolean" | "byte" | "short" | "char" | "return" | "throw" | "new" | "if" | "else" | "switch" | "case" | "default" | "for" | "while" | "do" | "break" | "continue" | "try" | "catch" | "finally" | "instanceof" | "null" | "true" | "false");
    if reserved || name.strip_prefix("arg").is_some_and(|suffix| !suffix.is_empty() && suffix.chars().all(|character| character.is_ascii_digit())) {
        name.insert_str(0, "local_");
    }
    if used.insert(name.clone()) { return name; }
    let base = name;
    let mut suffix = 2usize;
    loop {
        let candidate = format!("{base}_{suffix}");
        if used.insert(candidate.clone()) { return candidate; }
        suffix += 1;
    }
}

fn structure_dex_flow(text: &str) -> String {
    structure_linear_flow(text)
}

fn structure_linear_flow(text: &str) -> String {
    let mut lines = text.lines().map(str::to_owned).collect::<Vec<_>>();
    loop {
        let labels = lines.iter().enumerate().filter_map(|(index, line)| {
            flow_label(line).map(|label| (label.to_owned(), index))
        }).collect::<std::collections::BTreeMap<_, _>>();
        let mut uses = std::collections::BTreeMap::<String, usize>::new();
        for line in &lines {
            if let Some((_, target)) = flow_branch(line).or_else(|| flow_goto(line)) {
                *uses.entry(target.to_owned()).or_default() += 1;
            }
        }

        let mut transformed = false;
        let mut output = Vec::<String>::with_capacity(lines.len());
        let mut index = 0usize;
        while index < lines.len() {
            if let Some(head) = flow_label(&lines[index]) {
                if uses.get(head).copied() == Some(1) {
                    let branch_index = next_flow_line(&lines, index + 1);
                    if let Some(branch_index) = branch_index {
                        if let Some((condition, exit_label)) = flow_branch(&lines[branch_index]) {
                            if let Some(exit_index) = labels.get(exit_label).copied().filter(|exit| *exit > branch_index) {
                                if let Some(back_index) = (branch_index + 1..exit_index).find(|candidate| {
                                    flow_goto(&lines[*candidate]).is_some_and(|(target, _)| target == head)
                                }) {
                                    let (_, back_target) = flow_goto(&lines[back_index]).unwrap();
                                    if back_target == head
                                        && uses.get(exit_label).copied() == Some(1)
                                        && uses.get(head).copied() == Some(1)
                                        && same_flow_indent(&lines[branch_index], &lines[back_index])
                                        && flow_block_is_linear(&lines[branch_index + 1..back_index])
                                        && negate_flow_condition(condition).is_some()
                                    {
                                        let indent = flow_indent(&lines[index]);
                                        let body = &lines[branch_index + 1..back_index];
                                        output.push(format!("{indent}while ({}) {{", negate_flow_condition(condition).unwrap()));
                                        output.extend(flow_indent_block(body, &indent));
                                        output.push(format!("{indent}}}"));
                                        index = exit_index + 1;
                                        transformed = true;
                                        continue;
                                    }
                                }
                            }
                        }
                    }

                    if let Some(back_index) = (index + 1..lines.len()).find(|candidate| {
                        flow_branch(&lines[*candidate]).is_some_and(|(_, target)| target == head)
                    }) {
                        if let Some((condition, _)) = flow_branch(&lines[back_index]) {
                            if flow_block_is_linear(&lines[index + 1..back_index]) {
                                let indent = flow_indent(&lines[index]);
                                let body = &lines[index + 1..back_index];
                                output.push(format!("{indent}do {{"));
                                output.extend(flow_indent_block(body, &indent));
                                output.push(format!("{indent}}} while ({condition});"));
                                index = back_index + 1;
                                transformed = true;
                                continue;
                            }
                        }
                    }
                }
            }

            if let Some((condition, target)) = flow_branch(&lines[index]) {
                if uses.get(target).copied() == Some(1) {
                    if let Some(target_index) = labels.get(target).copied() {
                        if target_index == index + 2
                            && lines.get(index + 1).is_some_and(|line| {
                                let statement = line.trim();
                                statement.starts_with("return ") || statement == "return;"
                            })
                        {
                            let indent = flow_indent(&lines[index]);
                            output.push(format!("{indent}if (!({condition})) {}", lines[index + 1].trim()));
                            index = target_index + 1;
                            transformed = true;
                            continue;
                        }

                        if target_index > index + 1 && flow_block_is_linear(&lines[index + 1..target_index]) {
                            let indent = flow_indent(&lines[index]);
                            output.push(format!("{indent}if (!({condition})) {{"));
                            output.extend(flow_indent_block(&lines[index + 1..target_index], &indent));
                            output.push(format!("{indent}}}"));
                            index = target_index + 1;
                            transformed = true;
                            continue;
                        }

                        if target_index > index + 1 {
                            let join_goto = (index + 1..target_index).find(|candidate| {
                                same_flow_indent(&lines[index], &lines[*candidate])
                                    && flow_goto(&lines[*candidate]).is_some()
                            });
                            if let Some(join_goto) = join_goto {
                                let (_, join_label) = flow_goto(&lines[join_goto]).unwrap();
                                if let Some(join_index) = labels.get(join_label).copied().filter(|join| *join > target_index) {
                                    if uses.get(join_label).copied() == Some(1)
                                        && flow_block_is_linear(&lines[index + 1..join_goto])
                                        && flow_block_is_linear(&lines[target_index + 1..join_index])
                                    {
                                        let indent = flow_indent(&lines[index]);
                                        output.push(format!("{indent}if ({condition}) {{"));
                                        output.extend(flow_indent_block(&lines[target_index + 1..join_index], &indent));
                                        if lines[index + 1..join_goto].iter().any(|line| !line.trim().is_empty()) {
                                            output.push(format!("{indent}}} else {{"));
                                            output.extend(flow_indent_block(&lines[index + 1..join_goto], &indent));
                                        }
                                        output.push(format!("{indent}}}"));
                                        index = join_index + 1;
                                        transformed = true;
                                        continue;
                                    }
                                }
                            }
                        }
                    }
                }
            }

            output.push(lines[index].clone());
            index += 1;
        }
        if !transformed { break; }
        lines = output;
    }
    lines.join("\n")
}

fn flow_label(line: &str) -> Option<&str> {
    let label = line.trim().strip_suffix(':')?;
    (label.starts_with("L_") && !label.chars().any(char::is_whitespace)).then_some(label)
}

fn flow_branch(line: &str) -> Option<(&str, &str)> {
    let statement = line.trim();
    let condition = statement.strip_prefix("if (")?;
    let split = condition.rfind(") goto ")?;
    let target = condition[split + 7..].strip_suffix(';')?.trim();
    (!target.is_empty()).then_some((&condition[..split], target))
}

fn flow_goto(line: &str) -> Option<(&str, &str)> {
    let target = line.trim().strip_prefix("goto ")?.strip_suffix(';')?.trim();
    (!target.is_empty()).then_some(("goto", target))
}

fn next_flow_line(lines: &[String], start: usize) -> Option<usize> {
    (start..lines.len()).find(|index| !lines[*index].trim().is_empty())
}

fn flow_indent(line: &str) -> String {
    line.chars().take_while(|character| character.is_whitespace()).collect()
}

fn same_flow_indent(left: &str, right: &str) -> bool {
    flow_indent(left) == flow_indent(right)
}

fn flow_block_is_linear(lines: &[String]) -> bool {
    lines.iter().all(|line| {
        let statement = line.trim();
        statement.is_empty()
            || (!statement.ends_with(':')
                && flow_branch(line).is_none()
                && flow_goto(line).is_none()
                && !statement.starts_with("return ")
                && statement != "return;"
                && !statement.starts_with("throw ")
                && statement != "break;"
                && statement != "continue;"
                && !statement.contains('{')
                && !statement.contains('}'))
    })
}

fn flow_indent_block(lines: &[String], parent_indent: &str) -> Vec<String> {
    lines.iter().map(|line| {
        if line.trim().is_empty() { String::new() }
        else { format!("{parent_indent}    {}", line.trim()) }
    }).collect()
}

fn negate_flow_condition(condition: &str) -> Option<String> {
    let condition = condition.trim();
    if let Some(inner) = condition.strip_prefix("!(").and_then(|value| value.strip_suffix(')')) {
        return Some(inner.to_owned());
    }
    for (operator, inverse) in [("==", "!="), ("!=", "=="), ("<=", ">"), (">=", "<"), ("<", ">="), (">", "<=")] {
        if let Some((left, right)) = condition.split_once(operator) {
            if !left.trim().is_empty() && !right.trim().is_empty() {
                return Some(format!("{} {inverse} {}", left.trim(), right.trim()));
            }
        }
    }
    None
}

fn split_dex_instruction(line: &str) -> (&str, &str) {
    line.split_once(char::is_whitespace).map(|(opcode, operands)| (opcode, operands.trim())).unwrap_or((line.trim(), ""))
}

fn split_dex_operands(text: &str) -> Vec<&str> {
    let mut rows = Vec::new();
    let mut start = 0usize;
    let mut depth = 0i32;
    for (index, ch) in text.char_indices() {
        match ch { '{'|'['|'(' => depth += 1, '}'|']'|')' => depth -= 1, ',' if depth == 0 => { rows.push(text[start..index].trim()); start = index + 1; }, _ => {} }
    }
    if start < text.len() { rows.push(text[start..].trim()); }
    rows
}

fn parse_dex_integer(text: &str) -> Option<i64> {
    let value = text.trim().trim_start_matches('#');
    if let Some(hex) = value.strip_prefix("-0x") { i64::from_str_radix(hex, 16).ok().map(|number| -number) }
    else if let Some(hex) = value.strip_prefix("+0x").or_else(|| value.strip_prefix("0x")) { i64::from_str_radix(hex, 16).ok() }
    else { value.parse().ok() }
}

fn dex_label(pc: i64) -> String { format!("{}:", dex_label_ref(pc)) }
fn dex_label_ref(pc: i64) -> String { format!("L_{pc:04x}") }

fn translate_dex_catch(line: &str) -> Option<String> {
    let catch_all = line.starts_with(".catchall");
    let open = line.find('{')?;
    let close = line.find('}')?;
    let range = line[open + 1..close].split("..").map(str::trim).collect::<Vec<_>>();
    if range.len() != 2 { return None; }
    let start = parse_dex_integer(range[0].trim_start_matches('#'))?;
    let end = parse_dex_integer(range[1].trim_start_matches('#'))?;
    let handler = parse_dex_integer(line[close + 1..].trim().trim_start_matches('#'))?;
    let exception = if catch_all { "Throwable" } else { line.split_whitespace().nth(1).unwrap_or("Throwable") };
    Some(format!("exception_handler({}, {}..{}, {});", java_desc(exception), dex_label_ref(start), dex_label_ref(end), dex_label_ref(handler)))
}

fn translate_dex_invoke(opcode: &str, operands: &str) -> Option<(String, bool)> {
    if !opcode.starts_with("invoke-") && !matches!(opcode, "filled-new-array" | "filled-new-array/range") { return None; }
    let registers = operands.split_once('{')?.1.split_once('}')?.0.trim();
    let registers = if registers.is_empty() { Vec::new() } else { split_dex_operands(registers).into_iter().map(str::to_owned).collect::<Vec<_>>() };
    let tail = operands.split_once('}')?.1.trim().trim_start_matches(',').trim();
    if opcode.starts_with("filled-new-array") {
        let descriptor = tail.split(',').next()?.trim();
        return Some((format!("new {}[]{{{}}}", java_desc(descriptor), registers.join(", ")), true));
    }
    if opcode.contains("custom") { return Some((format!("dynamic_call({}, [{}])", tail, registers.join(", ")), true)); }
    let method = tail.split(',').next()?.trim().trim_matches('"');
    let (target, signature) = method.rsplit_once('(')?;
    let descriptor = format!("({signature}");
    let (owner, member) = target.rsplit_once("->").map(|(owner, member)| (java_desc(owner), member)).unwrap_or(("dynamic".into(), target));
    let name = member.split('(').next().unwrap_or(member);
    let (params, result) = descriptor.split_once(')')?;
    let param_types = descriptor_params(params);
    let static_call = opcode.contains("static");
    let mut register_at = 0usize;
    let receiver = if static_call { None } else { let value = registers.first().cloned(); if value.is_some() { register_at = 1; } value };
    let mut args = Vec::new();
    for ty in param_types {
        if let Some(value) = registers.get(register_at) { args.push(value.clone()); }
        register_at += if matches!(ty.as_str(), "J" | "D") { 2 } else { 1 };
    }
    let call = if let Some(receiver) = receiver { format!("{receiver}.{name}({})", args.join(", ")) }
        else { format!("{owner}.{name}({})", args.join(", ")) };
    Some((call, result != "V"))
}

fn descriptor_params(descriptor: &str) -> Vec<String> {
    let Some((params, _)) = descriptor.split_once(')') else { return Vec::new() };
    let bytes = params.as_bytes();
    let mut at = 1usize;
    let mut result = Vec::new();
    while at < bytes.len() {
        let start = at;
        while at < bytes.len() && bytes[at] == b'[' { at += 1; }
        if at < bytes.len() && bytes[at] == b'L' {
            at += 1;
            while at < bytes.len() && bytes[at] != b';' { at += 1; }
            at = (at + 1).min(bytes.len());
        } else { at = (at + 1).min(bytes.len()); }
        result.push(params[start..at].to_owned());
    }
    result
}

fn translate_dex_instruction(opcode: &str, operands: &str, pc: Option<i64>) -> Result<(Option<String>, bool), String> {
    let values = split_dex_operands(operands);
    let get = |index: usize| values.get(index).copied().unwrap_or("?");
    let branch_target = || pc.and_then(|at| values.last().and_then(|value| parse_dex_integer(value)).map(|offset| dex_label_ref(at.saturating_add(offset))));
    let statement = |value: String| Ok((Some(value), false));
    let binary = |operator: &str, two_address: bool, reverse: bool| {
        let (left, right) = if two_address { (get(0), get(1)) } else { (get(1), get(2)) };
        let (left, right) = if reverse { (right, left) } else { (left, right) };
        format!("{} = {left} {operator} {right};", get(0))
    };
    if opcode == "nop" { return statement(";".into()); }
    if opcode == "return-void" { return statement("return;".into()); }
    if opcode == "return" { return statement(format!("return {};", get(0))); }
    if opcode.starts_with("return-") { return statement(format!("return {};", get(0))); }
    if opcode == "move-exception" { return statement(format!("{} = caught_exception();", get(0))); }
    if opcode.starts_with("move") { return statement(format!("{} = {};", get(0), get(1))); }
    if opcode.starts_with("const-string") { return statement(format!("{} = {};", get(0), get(1))); }
    if opcode == "const-class" { return statement(format!("{} = {}.class;", get(0), java_desc(get(1)))); }
    if opcode == "const-method-handle" { return statement(format!("{} = method_handle({});", get(0), get(1))); }
    if opcode == "const-method-type" { return statement(format!("{} = method_type({});", get(0), get(1))); }
    if opcode.starts_with("const") { return statement(format!("{} = {};", get(0), get(1))); }
    if opcode == "new-instance" { return statement(format!("{} = new {}();", get(0), java_desc(get(1)))); }
    if opcode == "new-array" { return statement(format!("{} = new {}[{}];", get(0), java_desc(get(2)), get(1))); }
    if opcode == "check-cast" { return statement(format!("{} = ({}){};", get(0), java_desc(get(1)), get(0))); }
    if opcode == "instance-of" { return statement(format!("{} = {} instanceof {};", get(0), get(1), java_desc(get(2)))); }
    if opcode == "array-length" { return statement(format!("{} = {}.length;", get(0), get(1))); }
    if opcode == "throw" { return statement(format!("throw {};", get(0))); }
    if opcode == "monitor-enter" || opcode == "monitor-exit" { return statement(format!("{}({});", if opcode.ends_with("enter") { "monitor_enter" } else { "monitor_exit" }, get(0))); }
    if opcode.starts_with("if-") {
        let condition = opcode.trim_start_matches("if-");
        let zero = condition.ends_with('z');
        let operator = match condition.trim_end_matches('z') { "eq"=>"==", "ne"=>"!=", "lt"=>"<", "ge"=>">=", "gt"=>">", "le"=>"<=", _=>return Err(format!("Unsupported Dalvik conditional operation {opcode}")) };
        let target = branch_target().ok_or_else(|| format!("Branch target is unavailable for {opcode}"))?;
        return statement(format!("if ({} {operator} {}) goto {target};", get(0), if zero { "0" } else { get(1) }));
    }
    if opcode.starts_with("goto") { return statement(format!("goto {};", branch_target().ok_or_else(|| format!("Branch target is unavailable for {opcode}"))?)); }
    if matches!(opcode, "packed-switch" | "sparse-switch") { return statement(format!("switch ({}) {{}}", get(0))); }
    if opcode.starts_with("aget") { return statement(format!("{} = {}[{}];", get(0), get(1), get(2))); }
    if opcode.starts_with("aput") { return statement(format!("{}[{}] = {};", get(1), get(2), get(0))); }
    if opcode.starts_with("sget") || opcode.starts_with("iget") || opcode.starts_with("sput") || opcode.starts_with("iput") {
        let writing = opcode.starts_with("sput") || opcode.starts_with("iput");
        let instance = opcode.starts_with("iget") || opcode.starts_with("iput");
        let field_ref = get(if instance { 2 } else { 1 }).trim_matches('"');
        let field = field_ref.split(':').next().unwrap_or(field_ref);
        let access = if let Some((owner, member)) = field.split_once("->") { if instance { format!("{}.{}", get(1), member) } else { format!("{}.{}", java_desc(owner), member) } } else { field.to_owned() };
        if writing { return statement(format!("{access} = {};", get(0))); }
        return statement(format!("{} = {access};", get(0)));
    }
    if opcode.starts_with("cmp") {
        let compare = if opcode.contains("float") { "compare_float" } else if opcode.contains("double") { "compare_double" } else { "compare_signed" };
        let unordered = if opcode.starts_with("cmpl") { "negative" } else { "positive" };
        return statement(format!("{} = {compare}({}, {}, {unordered});", get(0), get(1), get(2)));
    }
    if opcode.starts_with("neg-") || opcode.starts_with("not-") { return statement(format!("{} = {}{};", get(0), if opcode.starts_with("neg-") { "-" } else { "~" }, get(1))); }
    if let Some((_, target)) = opcode.split_once("-to-") {
        let ty = match target { "int"=>"int", "long"=>"long", "float"=>"float", "double"=>"double", "byte"=>"byte", "char"=>"char", "short"=>"short", _=>"" };
        if !ty.is_empty() { return statement(format!("{} = ({ty}){};", get(0), get(1))); }
    }
    let name = opcode.split('-').next().unwrap_or(opcode);
    let operator = match name { "add"=>Some("+"), "sub"=>Some("-"), "rsub"=>Some("-"), "mul"=>Some("*"), "div"=>Some("/"), "rem"=>Some("%"), "and"=>Some("&"), "or"=>Some("|"), "xor"=>Some("^"), "shl"=>Some("<<"), "shr"=>Some(">>"), "ushr"=>Some(">>>"), _=>None };
    if let Some(operator) = operator {
        let two_address = opcode.contains("/2addr");
        return statement(binary(operator, two_address, name == "rsub"));
    }
    if opcode == "fill-array-data" { return statement(format!("fillArrayData({}, {});", get(0), get(1))); }
    if opcode.is_empty() { return Ok((None, false)); }
    Err(format!("Cannot translate decoded Dalvik operation {opcode}"))
}

fn java_desc(desc: &str) -> String {
    if desc.starts_with('L') && desc.ends_with(';') { desc[1..desc.len()-1].replace('/', ".") }
    else { crate::dex_model::java_type(desc) }
}

fn class_modifiers(access: u32) -> String {
    let mut values = Vec::new();
    if access & 0x1 != 0 { values.push("public"); }
    if access & 0x10 != 0 { values.push("final"); }
    if access & 0x200 != 0 { values.push("interface"); }
    else if access & 0x400 != 0 { values.push("abstract"); }
    if access & 0x2000 != 0 { values.push("@interface"); }
    values.join(" ")
}

fn member_modifiers(access: u32) -> String {
    let mut values = Vec::new();
    for (mask, name) in [(0x1,"public"),(0x2,"private"),(0x4,"protected"),(0x8,"static"),(0x10,"final"),(0x20,"synchronized"),(0x40,"volatile"),(0x80,"transient"),(0x100,"native"),(0x400,"abstract"),(0x800,"strictfp"),(0x1000,"synthetic")] { if access & mask != 0 { values.push(name); } }
    values.join(" ")
}

fn static_value(value: &crate::dex_model::StaticValue) -> String {
    use crate::dex_model::StaticValue::*;
    match value { Boolean(v)=>v.to_string(), Byte(v)|Short(v)|Int(v)=>v.to_string(), Char(v)=>format!("'{}'", char::from_u32(*v).unwrap_or('\u{fffd}')), Long(v)=>format!("{v}L"), Float(v)=>v.clone(), Double(v)=>v.clone(), String(v)=>format!("\"{}\"", v.replace('\\',"\\\\").replace('"',"\\\"")) }
}

fn indent(text: &str, spaces: usize) -> String {
    let pad = " ".repeat(spaces);
    text.lines().map(|line| format!("{pad}{line}\n")).collect()
}
