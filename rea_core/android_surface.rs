const JNI_CANDIDATE_BYTE_BUDGET: usize = 1_048_576;
const JNI_CANDIDATE_NAME_BUDGET: usize = 32;

struct NativeDecl {
    class_name: String,
    method_name: String,
    descriptor: String,
    dex_entry: String,
    dex_index: usize,
    class_index: usize,
    method_index: usize,
    source_index: usize,
    overloaded: bool,
}

fn inspect_jni(args: &Json) -> Result<Json, String> {
    let map = expect_keys(args, &["class_name", "method_names", "descriptors", "abis", "library_paths", "path", "detail", "view"])?;
    let _detail = detail_choice(map, "summary")?;
    let class_filter = optional(map, "class_name")?;
    let method_filter = string_list(map.get("method_names"))?;
    let descriptor_filter = string_list(map.get("descriptors"))?;
    let abi_filter = string_list(map.get("abis"))?;
    let path_filter = string_list(map.get("library_paths"))?;
    let path = required(map, "path")?;
    let (bytes, digest) = read_bounded(path)?;
    let selection_empty = matches!(&method_filter, Some(items) if items.is_empty())
        || matches!(&descriptor_filter, Some(items) if items.is_empty())
        || matches!(&abi_filter, Some(items) if items.is_empty())
        || matches!(&path_filter, Some(items) if items.is_empty());
    let mut notes = vec![
        "Export name matches are static. A candidate string does not prove runtime registration.".into(),
        "Library bytes were read from the package. No library was loaded.".into(),
    ];
    let mut declarations = Vec::new();
    let mut libraries = Vec::new();
    let mut bindings = Vec::new();
    let mut candidates = Vec::new();
    let mut partial = false;
    if !selection_empty {
        obey_deadline()?;
        let loaded = load_apk(path)?;
        let mut natives = Vec::new();
        let mut overload_counts: BTreeMap<(String, String), usize> = BTreeMap::new();
        for (dex_index, image) in loaded.images.iter().enumerate() {
            obey_deadline()?;
            for (class_index, class) in image.classes.iter().enumerate() {
                for (method_index, method) in class.methods.iter().enumerate() {
                    if method.access & 0x100 == 0 {
                        continue;
                    }
                    let key = (class.dotted.clone(), method.name.clone());
                    *overload_counts.entry(key).or_insert(0) += 1;
                    natives.push(NativeDecl {
                        class_name: class.dotted.clone(),
                        method_name: method.name.clone(),
                        descriptor: method.descriptor.clone(),
                        dex_entry: image.name.clone(),
                        dex_index,
                        class_index,
                        method_index,
                        source_index: natives.len(),
                        overloaded: false,
                    });
                }
            }
        }
        for native in &mut natives {
            native.overloaded = overload_counts.get(&(native.class_name.clone(), native.method_name.clone())).copied().unwrap_or(0) > 1;
        }
        for native in &natives {
            if class_filter.is_some_and(|expected| expected != native.class_name) {
                continue;
            }
            if method_filter.as_ref().is_some_and(|expected| !expected.iter().any(|item| item == &native.method_name)) {
                continue;
            }
            if descriptor_filter.as_ref().is_some_and(|expected| !expected.iter().any(|item| item == &native.descriptor)) {
                continue;
            }
            let id = format!("{}:{}#{}{}", native.dex_entry, native.class_name, native.method_name, native.descriptor);
            let symbols = jni_binding_names(&native.class_name, &native.method_name, &native.descriptor, native.overloaded);
            declarations.push(obj(&[
                ("declaration_id", s(&id)),
                ("source_index", n(native.source_index)),
                ("class_name", s(&native.class_name)),
                ("method_name", s(&native.method_name)),
                ("descriptor", s(&native.descriptor)),
                ("dex_entry", s(&native.dex_entry)),
                ("dex_entry_index", n(native.dex_index)),
                ("class_index", n(native.class_index)),
                ("method_index", n(native.method_index)),
                ("symbols", Json::Arr(symbols.into_iter().map(s).collect())),
            ]));
        }
        let members = unzip_matching(&bytes, 64, &|name| library_selected(name, abi_filter.as_deref(), path_filter.as_deref()))?;
        let mut candidate_budget = JNI_CANDIDATE_BYTE_BUDGET;
        let mut candidate_stopped = false;
        for (index, member) in members.iter().enumerate() {
            obey_deadline()?;
            let abi = member.name.split('/').nth(1).unwrap_or("").to_string();
            let info = elf_library(&member.data);
            if info.failure.is_some() {
                partial = true;
            }
            let library_id = format!("{index}:{}", member.name);
            libraries.push(obj(&[
                ("library_id", s(&library_id)),
                ("source_index", n(index)),
                ("source_key", s(&member.name)),
                ("path", s(&member.name)),
                ("source_path", s(&member.name)),
                ("abi", s(&abi)),
                ("sha256", s(hex(&sha256(&member.data)))),
                ("size", n(member.data.len())),
                ("declared_size", n(member.data.len())),
                ("compressed_size", Json::Null),
                ("abi_compatibility", s("packaged-path")),
                ("byte_order", s(info.byte_order)),
                ("architecture", s(&info.architecture)),
                ("bits", n(info.bits)),
                ("jni_on_load", Json::Bool(info.jni_on_load)),
                ("coverage", s(if info.failure.is_some() { "partial" } else { "complete" })),
                ("export_count", n(info.exports.len())),
                ("table_count", n(info.table_count)),
                ("table_entry_count", n(info.table_entries)),
                ("unknowns", Json::Arr(Vec::new())),
                ("failure", info.failure.clone().map(s).unwrap_or(Json::Null)),
            ]));
            let mut export_at = BTreeMap::new();
            for (export_index, export) in info.exports.iter().enumerate() {
                export_at.entry(export.name.as_str()).or_insert(export_index);
            }
            let mut pending: Vec<(String, Vec<Json>)> = Vec::new();
            for declaration in &declarations {
                let symbols = declaration.get("symbols")?.array()?;
                let mut matched = false;
                for symbol in symbols {
                    let name = symbol.text()?;
                    if let Some(export_index) = export_at.get(name).copied() {
                        let export = &info.exports[export_index];
                        matched = true;
                        let declaration_id = declaration.get("declaration_id")?.clone();
                        let relation = hex(&sha256(format!("{}|{library_id}|{name}", declaration_id.text()?).as_bytes()));
                        bindings.push(obj(&[
                            ("relation_id", s(&relation)),
                            ("declaration_id", declaration_id),
                            ("library_id", s(&library_id)),
                            ("abi", s(&abi)),
                            ("symbol", s(name)),
                            ("symbol_value", n(export.value)),
                            ("slot", n(export.index)),
                            ("status", s("matched")),
                            ("candidate_ids", Json::Arr(Vec::new())),
                            ("unknowns", Json::Arr(Vec::new())),
                            ("coverage", s("export")),
                        ]));
                    }
                }
                if matched {
                    continue;
                }
                let method_name = declaration.get("method_name")?.text()?.to_string();
                if method_name.is_empty() {
                    continue;
                }
                if let Some(found) = pending.iter_mut().find(|(name, _)| name == &method_name) {
                    found.1.push(declaration.clone());
                } else {
                    pending.push((method_name, vec![declaration.clone()]));
                }
            }
            if candidate_stopped {
                continue;
            }
            if pending.len() > JNI_CANDIDATE_NAME_BUDGET {
                partial = true;
                candidate_stopped = true;
                notes.push("JNI candidate scan stopped at the name budget.".into());
                pending.truncate(JNI_CANDIDATE_NAME_BUDGET);
            }
            for (method_name, decls) in pending {
                if candidate_budget < member.data.len() {
                    partial = true;
                    candidate_stopped = true;
                    notes.push("JNI candidate scan stopped at the work budget.".into());
                    break;
                }
                candidate_budget -= member.data.len();
                let needle = format!("{method_name}\0");
                let Some(at) = find_within(&member.data, needle.as_bytes())? else { continue };
                for declaration in decls {
                    let declaration_id = declaration.get("declaration_id")?.clone();
                    let relation = hex(&sha256(format!("{}|{library_id}|candidate|{at}", declaration_id.text()?).as_bytes()));
                    candidates.push(obj(&[
                        ("relation_id", s(&relation)),
                        ("candidate_id", s(&relation)),
                        ("declaration_id", declaration_id.clone()),
                        ("declaration_ids", Json::Arr(vec![declaration_id])),
                        ("library_id", s(&library_id)),
                        ("basis", s("byte-pattern")),
                        ("name", s(&method_name)),
                        ("descriptor", declaration.get("descriptor")?.clone()),
                        ("address", Json::Null),
                        ("file_offset", n(at)),
                        ("class_attribution", declaration.get("class_name")?.clone()),
                        ("export_source_index", Json::Null),
                        ("table", Json::Null),
                        ("coverage", s("candidate")),
                    ]));
                    partial = true;
                }
            }
        }
    }
    if partial {
        notes.push("At least one library or candidate is partial.".into());
    }
    let result = obj(&[
        ("engine", engine(1)),
        ("declarations", Json::Arr(declarations)),
        ("libraries", Json::Arr(libraries)),
        ("bindings", Json::Arr(bindings)),
        ("candidates", Json::Arr(candidates)),
        ("coverage", s(if partial { "partial" } else { "complete" })),
    ]);
    let evidence = format!("ev_{}", hex(&sha256(canonical(&result).as_bytes())));
    let body = if let Some(view) = map.get("view") {
        page_named(&result, view, &evidence)?
    } else {
        result
    };
    Ok(file_envelope("inspect_android_jni_bindings", path, &digest, &notes, body))
}

fn inspect_signature(args: &Json) -> Result<Json, String> {
    let map = expect_keys(args, &["path", "idsig_path", "detail", "view"])?;
    let _detail = detail_choice(map, "summary")?;
    let path = required(map, "path")?;
    let (bytes, digest) = read_bounded(path)?;
    let mut notes = vec![
        "v2/v3 signer verification compares the first certificate SubjectPublicKeyInfo with the embedded signer public key.".into(),
        "Lineage trust and v1 entry coverage were not verified.".into(),
    ];
    let mut signers = Vec::new();
    let mut digests = Vec::new();
    let mut lineage = Vec::new();
    let mut partial = false;
    let v1 = unzip_matching(&bytes, 32, &|name| {
        let lower = name.to_ascii_lowercase();
        lower.starts_with("meta-inf/") && (lower.ends_with(".rsa") || lower.ends_with(".dsa") || lower.ends_with(".ec") || lower.ends_with(".sf"))
    })?;
    let mut v1_row = 0usize;
    for member in v1.iter().filter(|member| {
        let lower = member.name.to_ascii_lowercase();
        lower.ends_with(".rsa") || lower.ends_with(".dsa") || lower.ends_with(".ec")
    }) {
        obey_deadline()?;
        let (certs, truncated) = der_certificates(&member.data)?;
        if truncated {
            partial = true;
            notes.push("v1 certificate output stopped at the row budget".into());
        }
        if certs.is_empty() {
            partial = true;
            signers.push(signer_row("v1", v1_row, None, &member.name, "certificate bytes were not found in the signature file"));
            v1_row += 1;
        } else {
            for cert in &certs {
                if signers.len() >= MAX_SIGNATURE_ROWS {
                    partial = true;
                    notes.push("signer rows stopped at the output budget".into());
                    break;
                }
                signers.push(signer_row("v1", v1_row, Some(cert), &member.name, ""));
                v1_row += 1;
            }
        }
    }
    let block = match signing_block(&bytes) {
        Ok(block) => block,
        Err(error) => return Err(error),
    };
    let content_digest = match &block {
        Some(block) => Some(signing_content_sha256(&bytes, block)?),
        None => None,
    };
    let mut stamp = obj(&[("present", Json::Bool(false)), ("block_id", Json::Null), ("sha256", Json::Null), ("bytes", n(0))]);
    if let Some(block) = &block {
        for pair in &block.pairs {
            let scheme = match pair.id {
                0x7109_871a => "v2",
                0xf053_68c0 => "v3",
                0x1b93_ad61 => "v3.1",
                0x6dff_800d | 0x2d4b_6c21 => {
                    stamp = obj(&[
                        ("present", Json::Bool(true)),
                        ("block_id", n(pair.id)),
                        ("sha256", s(hex(&sha256(&pair.value)))),
                        ("bytes", n(pair.value.len())),
                    ]);
                    continue;
                }
                _ => continue,
            };
            match parse_signers(scheme, &pair.value, content_digest.as_ref()) {
                Ok(parsed) => {
                    partial |= parsed.partial;
                    for signer in &parsed.signers {
                        if let Ok(text) = signer.get("decode_error").and_then(|item| item.text()) {
                            notes.push(format!("{scheme} signer: {text}"));
                        }
                    }
                    if signers.len().saturating_add(parsed.signers.len()) > MAX_SIGNATURE_ROWS
                        || digests.len().saturating_add(parsed.digests.len()) > MAX_DIGEST_ROWS
                        || lineage.len().saturating_add(parsed.lineage.len()) > MAX_LINEAGE_NODES
                    {
                        partial = true;
                        notes.push(format!("{scheme} signer output stopped at the row budget"));
                    }
                    let room = MAX_SIGNATURE_ROWS.saturating_sub(signers.len());
                    signers.extend(parsed.signers.into_iter().take(room));
                    let room = MAX_DIGEST_ROWS.saturating_sub(digests.len());
                    digests.extend(parsed.digests.into_iter().take(room));
                    let room = MAX_LINEAGE_NODES.saturating_sub(lineage.len());
                    lineage.extend(parsed.lineage.into_iter().take(room));
                }
                Err(error) => {
                    partial = true;
                    notes.push(format!("{scheme} signer block: {error}"));
                }
            }
        }
    }
    let v4 = read_v4_sidecar(path, optional(map, "idsig_path")?, content_digest.as_ref(), &mut signers, &mut digests, &mut partial, &mut notes)?;
    for signer in &signers {
        let is_v2v3 = signer.get("scheme").and_then(|item| item.text()).is_ok_and(|scheme| matches!(scheme, "v2" | "v3" | "v3.1"));
        if !is_v2v3 { continue; }
        let signer_id = signer.get("id").and_then(|item| item.text()).unwrap_or("unknown");
        match signer.get("certificate_key_binding").and_then(|item| item.text()).unwrap_or("not_performed") {
            "mismatched" => notes.push(format!("{signer_id} certificate-key binding failed: the first certificate SubjectPublicKeyInfo does not equal the embedded signer public key.")),
            "not_performed" => notes.push(format!("{signer_id} certificate-key binding was not performed because the first certificate SubjectPublicKeyInfo could not be established.")),
            _ => {}
        }
    }
    let compared_digests = digests.iter().filter(|digest| matches!(digest.get("matches_apk"), Ok(Json::Bool(_)))).count();
    let content_digest_verification = if compared_digests == 0 {
        "not_performed"
    } else if compared_digests == digests.len() {
        "performed"
    } else {
        "partial"
    };
    let mut verified_signer_count = 0usize;
    let mut complete_signature_checks = true;
    for signer in &signers {
        let is_v2v3 = signer.get("scheme").and_then(|item| item.text()).is_ok_and(|scheme| matches!(scheme, "v2" | "v3" | "v3.1"));
        if !is_v2v3 {
            continue;
        }
        verified_signer_count += 1;
        let status = signer.get("signature_verification").and_then(|item| item.text()).unwrap_or("not_performed");
        if status != "verified" && status != "failed" {
            complete_signature_checks = false;
        }
    }
    let signature_verification = if verified_signer_count == 0 {
        "not_performed"
    } else if complete_signature_checks {
        "performed"
    } else {
        "partial"
    };
    let result = obj(&[
        ("engine", engine(1)),
        ("file_sha256", s(&digest)),
        ("signature_verification", s(signature_verification)),
        ("content_digest_verification", s(content_digest_verification)),
        ("signers", Json::Arr(signers)),
        ("digests", Json::Arr(digests)),
        ("lineage", Json::Arr(lineage)),
        ("source_stamp", stamp),
        ("v4", v4),
        ("coverage", s(if partial { "partial" } else { "complete" })),
    ]);
    let evidence = format!("ev_{}", hex(&sha256(canonical(&result).as_bytes())));
    let body = if let Some(view) = map.get("view") {
        page_signature(&result, view, &evidence)?
    } else {
        result
    };
    Ok(file_envelope("inspect_apk_signature", path, &digest, &notes, body))
}

fn inspect_dart(args: &Json) -> Result<Json, String> {
    let map = expect_keys(args, &["pool_policy", "path", "abi", "detail"])?;
    let detail = detail_choice(map, "complete")?;
    let path = required(map, "path")?;
    let (bytes, digest) = read_bounded(path)?;
    let abi = optional(map, "abi")?;
    let members = unzip_matching(&bytes, 16, &|name| name.starts_with("lib/") && (name.ends_with("/libapp.so") || name.ends_with("/libflutter.so")))?;
    let chosen = members.iter().filter(|member| member.name.ends_with("/libapp.so")).find(|member| abi.map(|wanted| member.name.split('/').nth(1) == Some(wanted)).unwrap_or(true));
    let Some(member) = chosen else {
        return Err("APK has no packaged snapshot library for the requested ABI".into());
    };
    let observed_abi = member.name.split('/').nth(1).unwrap_or("").to_string();
    let policy = map.get("pool_policy").map(object).transpose()?;
    let contains = policy.and_then(|item| item.get("contains")).map(|value| value.text()).transpose()?;
    let uri_limit = policy_limit(policy, "uri_limit", 256)?;
    let token_limit = policy_limit(policy, "token_limit", 256)?;
    let run_bytes = policy_limit(policy, "run_bytes", 128)?;
    let token_bytes = policy_limit(policy, "token_bytes", 64)?;
    let snapshot = find_snapshot(&member.data)?;
    let (package_uris, package_limited) = scan_strings(&member.data, "package:", uri_limit, run_bytes, contains)?;
    let (dart_uris, dart_limited) = scan_strings(&member.data, "dart:", uri_limit, run_bytes, contains)?;
    let (tokens, token_limited) = scan_tokens(&member.data, token_limit, token_bytes, contains)?;
    let limited = package_limited || dart_limited || token_limited;
    let evidence = format!("ev_{}", hex(&sha256(&member.data)));
    let mut notes = vec![
        "String counts are lower bounds from byte patterns. They are not a complete object pool.".into(),
        "The snapshot was not executed.".into(),
    ];
    if limited {
        notes.push("A pool budget stopped the scan before the library ended. Page exhaustion does not prove complete pool coverage.".into());
    }
    if let Some(note) = snapshot.note.clone() {
        notes.push(note);
    }
    let package_count = package_uris.len();
    let dart_count = dart_uris.len();
    let token_count = tokens.len();
    let mut fields = vec![
        ("engine", engine(1)),
        ("abi", s(&observed_abi)),
        ("library", s(&member.name)),
        ("library_sha256", s(hex(&sha256(&member.data)))),
        ("profile", s(snapshot.profile)),
        ("kind", snapshot.kind.map(n).unwrap_or(Json::Null)),
        ("magic_offset", snapshot.magic_offset.map(n).unwrap_or(Json::Null)),
        ("header_words", Json::Arr(snapshot.header.iter().copied().map(n).collect())),
        ("scan_limited", Json::Bool(limited)),
        ("coverage", s("lower-bound")),
    ];
    if detail == "summary" {
        fields.push(("parent_evidence_id", s(&evidence)));
        fields.push(("collections", Json::Arr(vec![s("package_uris"), s("dart_uris"), s("class_like_tokens")])));
        fields.push(("package_uri_count", n(package_count)));
        fields.push(("dart_uri_count", n(dart_count)));
        fields.push(("class_like_token_count", n(token_count)));
        let page = 32usize;
        fields.push(("package_uris", Json::Arr(package_uris.into_iter().take(page).map(s).collect())));
        fields.push(("dart_uris", Json::Arr(dart_uris.into_iter().take(page).map(s).collect())));
        fields.push(("class_like_tokens", Json::Arr(tokens.into_iter().take(page).map(s).collect())));
        fields.push(("next_offset", if package_count > page || dart_count > page || token_count > page { n(page) } else { Json::Null }));
    } else {
        fields.push(("package_uris", Json::Arr(package_uris.into_iter().map(s).collect())));
        fields.push(("dart_uris", Json::Arr(dart_uris.into_iter().map(s).collect())));
        fields.push(("class_like_tokens", Json::Arr(tokens.into_iter().map(s).collect())));
    }
    Ok(file_envelope("inspect_dart_aot", path, &digest, &notes, obj(&fields)))
}

fn decode_resources(args: &Json) -> Result<Json, String> {
    let map = expect_keys(args, &[
        "path", "include_strings", "string_offset", "string_limit", "max_total_strings",
        "max_string_table_bytes", "max_total_string_table_bytes", "string_tables_only",
        "locale", "locales", "decode_timeout_ms",
    ])?;
    let timeout_ms = match map.get("decode_timeout_ms") {
        None => 600_000u64,
        Some(value) => {
            let parsed = json_usize(value, "decode_timeout_ms")?;
            if parsed == 0 || parsed > 2_147_483_647 {
                return Err("decode_timeout_ms must be an integer from 1 to 2147483647".into());
            }
            parsed as u64
        }
    };
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(timeout_ms);
    decode_resources_until(map, deadline)
}

fn decode_resources_until(map: &BTreeMap<String, Json>, deadline: std::time::Instant) -> Result<Json, String> {
    let path = required(map, "path")?;
    let per_table = positive_limit(map, "max_string_table_bytes")?;
    let total_budget = positive_limit(map, "max_total_string_table_bytes")?;
    let string_tables_only = match map.get("string_tables_only") {
        None => false,
        Some(Json::Bool(value)) => *value,
        Some(_) => return Err("string_tables_only must be a boolean".into()),
    };
    let include_strings = match map.get("include_strings") {
        None => true,
        Some(Json::Bool(value)) => *value,
        Some(_) => return Err("include_strings must be a boolean".into()),
    };
    let string_offset = map.get("string_offset").map(|value| json_usize(value, "string_offset")).transpose()?.unwrap_or(0);
    let string_limit = map.get("string_limit").map(|value| json_usize(value, "string_limit")).transpose()?.unwrap_or(2000).min(10_000);
    let max_total = positive_limit(map, "max_total_strings")?;
    check_deadline(deadline)?;
    let (bytes, digest) = read_bounded(path)?;
    check_deadline(deadline)?;
    let names = zip_names(&bytes, deadline)?;
    let decoded_files = names.iter().filter(|name| *name == "AndroidManifest.xml" || *name == "resources.arsc" || name.starts_with("res/")).count();
    let members = unzip_matching(&bytes, 4, &|name| name == "AndroidManifest.xml" || name == "resources.arsc")?;
    let manifest_member = members.iter().find(|member| member.name == "AndroidManifest.xml").ok_or("APK has no AndroidManifest.xml member")?;
    check_deadline(deadline)?;
    let binary = manifest_member.data.starts_with(&[0x03, 0x00]);
    let discovered = if binary { binary_preflight(&manifest_member.data)? } else { Vec::new() };
    check_deadline(deadline)?;
    let mut manifest = if binary {
        axml::decode(&manifest_member.data)?
    } else {
        let text = String::from_utf8(manifest_member.data.clone()).map_err(|_| "AndroidManifest.xml is neither binary XML nor UTF-8 text".to_string())?;
        axml::parse_text(&text)?
    };
    check_deadline(deadline)?;
    ensure_shallow(&manifest.root)?;
    let _ = bind_namespaces(&mut manifest.root, &discovered);
    axml::refresh_text(&mut manifest)?;
    let root = &manifest.root;
    let package_name = root.plain_attr("package").map(str::to_string);
    let version_name = root.android_attr("versionName").map(str::to_string);
    let version_code = root.android_attr("versionCode").map(str::to_string);
    let mut min_sdk = None;
    let mut target_sdk = None;
    for child in root.elements() {
        check_deadline(deadline)?;
        if child.name == "uses-sdk" {
            min_sdk = child.android_attr("minSdkVersion").map(str::to_string);
            target_sdk = child.android_attr("targetSdkVersion").map(str::to_string);
        }
    }
    let mut locales = Vec::new();
    let mut pool = Vec::new();
    let mut string_status = "complete".to_string();
    let mut string_reason = String::new();
    let mut locale_reason = String::new();
    if let Some(table) = members.iter().find(|member| member.name == "resources.arsc") {
        if string_tables_only {
            locale_reason = "string_tables_only skips resource configuration entries".into();
        } else {
            let (found, stop) = resource_locales(&table.data, deadline)?;
            locales = found;
            if let Some(reason) = stop {
                locale_reason = reason;
            }
        }
        let (pools, pools_stopped) = if string_tables_only {
            resource_string_pools(&table.data, deadline)?
        } else {
            let (pool, stopped) = resource_pool(&table.data)?;
            (pool.into_iter().collect(), stopped)
        };
        if let Some(reason) = pools_stopped {
            string_status = "partial".into();
            string_reason = reason.into();
        } else if pools.is_empty() && !string_tables_only {
            string_status = "partial".into();
            string_reason = "the shared resource string pool was not recovered".into();
        }
        let mut remaining = total_budget.unwrap_or(usize::MAX);
        for strings in pools {
            check_deadline(deadline)?;
            let (kept, stopped) = take_string_budget(strings, per_table, &mut remaining, total_budget.is_some());
            if stopped {
                string_status = "partial".into();
                string_reason = "string table byte budget stopped the pool".into();
            }
            pool.extend(kept);
            if stopped {
                break;
            }
        }
    } else if per_table.is_some() || total_budget.is_some() {
        string_status = "partial".into();
        string_reason = "the package has no resource string table".into();
    }
    let requested = string_list(map.get("locales"))?;
    let one = optional(map, "locale")?;
    let mut locale_filter = requested.unwrap_or_default();
    if let Some(tag) = one {
        locale_filter.push(tag.to_string());
    }
    if !locale_filter.is_empty() {
        locales.retain(|locale| locale_filter.iter().any(|tag| tag == locale));
    }
    if let Some(max_total) = max_total {
        if pool.len() > max_total {
            pool.truncate(max_total);
            string_status = "partial".into();
            string_reason = "max_total_strings stopped the pool".into();
        }
    }
    let total = pool.len();
    let page = if include_strings {
        let mut page = Vec::new();
        for (index, value) in pool.iter().skip(string_offset).take(string_limit).enumerate() {
            if std::time::Instant::now() >= deadline {
                string_status = "partial".into();
                string_reason = "decode_timeout_ms elapsed before decoding finished".into();
                break;
            }
            page.push((string_offset + index, value.clone()));
        }
        page
    } else {
        Vec::new()
    };
    let returned = page.len();
    let next = string_offset + returned;
    let mut notes = vec![
        "Manifest and resource strings are decoded in-process. Archive entry bodies other than the manifest and resource table are counted from their names and are not expanded.".into(),
        "String rows come from the shared resource string pool. Locale tags come from resource configurations.".into(),
    ];
    if string_tables_only {
        notes.push("string_tables_only reads string pools and does not expand resource configuration entries.".into());
    }
    if !string_reason.is_empty() {
        notes.push(string_reason.clone());
    }
    if !locale_reason.is_empty() {
        notes.push(locale_reason);
    }
    let result = obj(&[
        ("engine", engine(1)),
        ("package_name", package_name.map(s).unwrap_or(Json::Null)),
        ("version_name", version_name.filter(|text| !text.is_empty()).map(s).unwrap_or(Json::Null)),
        ("version_code", version_code.filter(|text| !text.is_empty()).map(s).unwrap_or(Json::Null)),
        ("min_sdk", min_sdk.filter(|text| !text.is_empty()).map(s).unwrap_or(Json::Null)),
        ("target_sdk", target_sdk.filter(|text| !text.is_empty()).map(s).unwrap_or(Json::Null)),
        ("manifest", obj(&[("status", s("complete")), ("text", s(&manifest.text))])),
        ("locales", Json::Arr(locales.into_iter().map(s).collect())),
        ("decoded_file_count", n(decoded_files)),
        ("strings", Json::Arr(page.into_iter().map(|(index, value)| obj(&[
            ("index", n(index)),
            ("value", s(value)),
            ("locale", s("pool")),
        ])).collect())),
        ("string_table", obj(&[
            ("status", s(&string_status)),
            ("reason", if string_reason.is_empty() { Json::Null } else { s(&string_reason) }),
            ("total", n(total)),
            ("offset", n(string_offset)),
            ("returned", n(returned)),
            ("next_offset", if next >= total { Json::Null } else { n(next) }),
        ])),
    ]);
    Ok(file_envelope("decode_android_resources", path, &digest, &notes, result))
}

const GRAPH_ENTRY_CAP: usize = 10_000;

fn project_graph(args: &Json) -> Result<Json, String> {
    let map = expect_keys(args, &["inventory_evidence"])?;
    let evidence = map.get("inventory_evidence").ok_or("Missing inventory_evidence")?;
    let items = evidence.array().map_err(|_| "inventory_evidence must be an array".to_string())?;
    if items.is_empty() {
        return empty_android_graph();
    }
    let mut resolved = Vec::with_capacity(items.len());
    for (index, item) in items.iter().enumerate() {
        obey_deadline()?;
        resolved.push(resolve_graph_evidence(item, index)?);
    }
    let mut pages = Vec::new();
    for item in &resolved {
        pages.extend(android_inventory_pages(item)?);
    }
    if pages.is_empty() {
        return Err("Inventory Evidence contains no authenticated inventory pages".into());
    }
    project_android_inventory(&resolved, &pages)
}

fn empty_android_graph() -> Result<Json, String> {
    let source_ids = Vec::<String>::new();
    let limitations = vec!["No inventory Evidence was provided; no Android application graph could be projected.".to_string()];
    let base = obj(&[
        ("root_sha256", Json::Null),
        ("root_format", Json::Null),
        ("source_evidence_ids", Json::Arr(Vec::new())),
        ("components", obj(&[
            ("manifests", Json::Arr(Vec::new())),
            ("resources", Json::Arr(Vec::new())),
            ("dex", Json::Arr(Vec::new())),
            ("jvm_classes", Json::Arr(Vec::new())),
            ("native_libraries", Json::Arr(Vec::new())),
            ("javascript", Json::Arr(Vec::new())),
            ("signing", Json::Arr(Vec::new())),
        ])),
        ("unavailable_components", Json::Arr(Vec::new())),
        ("runtime_families", Json::Arr(Vec::new())),
        ("bridge_candidates", Json::Arr(Vec::new())),
        ("bridge_candidate_coverage", obj(&[
            ("status", s("complete")),
            ("total_candidates", n(0)),
            ("emitted_candidates", n(0)),
            ("omitted_candidates", n(0)),
        ])),
        ("coverage", obj(&[
            ("status", s("no-inventory")),
            ("inventory_complete", Json::Bool(false)),
        ])),
        ("limitations", Json::Arr(limitations.iter().map(|value| s(value)).collect())),
    ]);
    let projection_id = format!("adp_{}", semantic_hex(&base));
    let normalized = obj(&[
        ("projection_id", s(&projection_id)),
        ("root_sha256", base.get("root_sha256")?.clone()),
        ("root_format", base.get("root_format")?.clone()),
        ("source_evidence_ids", base.get("source_evidence_ids")?.clone()),
        ("components", base.get("components")?.clone()),
        ("unavailable_components", base.get("unavailable_components")?.clone()),
        ("runtime_families", base.get("runtime_families")?.clone()),
        ("bridge_candidates", base.get("bridge_candidates")?.clone()),
        ("bridge_candidate_coverage", base.get("bridge_candidate_coverage")?.clone()),
        ("coverage", base.get("coverage")?.clone()),
        ("limitations", base.get("limitations")?.clone()),
    ]);
    android_evidence(&[], &Json::Null, &source_ids, normalized, &limitations)
}

struct ComponentWalk {
    count_limited: bool,
    depth_limited: bool,
    nested_retained: bool,
}

fn is_retained(value: &Json) -> bool {
    value.get("kind").and_then(|kind| kind.text()).ok() == Some("retained-evidence")
}

fn collect_components(value: &Json, out: &mut Vec<Json>, depth: usize, walk: &mut ComponentWalk) -> Result<(), String> {
    obey_deadline()?;
    if out.len() >= GRAPH_ENTRY_CAP {
        walk.count_limited = true;
        return Ok(());
    }
    if depth > 8 {
        if matches!(value, Json::Arr(items) if !items.is_empty()) || matches!(value, Json::Obj(map) if !map.is_empty()) {
            walk.depth_limited = true;
        }
        return Ok(());
    }
    match value {
        Json::Arr(items) => {
            for item in items {
                collect_components(item, out, depth + 1, walk)?;
                if out.len() >= GRAPH_ENTRY_CAP {
                    walk.count_limited = true;
                    return Ok(());
                }
            }
        }
        Json::Obj(map) => {
            if is_retained(value) {
                walk.nested_retained = true;
                return Ok(());
            }
            if let Some(path) = map.get("path").or_else(|| map.get("name")).and_then(|item| item.text().ok()) {
                if path.contains('.') || path.contains('/') {
                    let family = runtime_family(path);
                    out.push(obj(&[
                        ("path", s(path)),
                        ("sha256", map.get("sha256").cloned().unwrap_or(Json::Null)),
                        ("bytes", map.get("bytes").cloned().unwrap_or(Json::Null)),
                        ("runtime_family", s(family)),
                    ]));
                    if out.len() >= GRAPH_ENTRY_CAP {
                        walk.count_limited = true;
                        return Ok(());
                    }
                }
            }
            for child in map.values() {
                collect_components(child, out, depth + 1, walk)?;
                if walk.count_limited {
                    return Ok(());
                }
            }
        }
        _ => {}
    }
    Ok(())
}

fn component_family(path: &str, walked: &[Json], walk: &ComponentWalk) -> &'static str {
    let family = runtime_family(path);
    let agreed = match family {
        "android-manifest" => android_manifest_path(path),
        "android-resources" => android_resource_path(path),
        "dalvik-bytecode" => android_suffix_path(path, "dex"),
        _ => false,
    };
    if !agreed {
        return "file";
    }
    if walk.count_limited || walk.depth_limited || walk.nested_retained {
        return family;
    }
    match walked.iter().find(|item| json_text(item, "path") == path) {
        Some(item) if json_text(item, "runtime_family") == family => family,
        Some(_) => "file",
        None => family,
    }
}

fn runtime_family(path: &str) -> &'static str {
    let lower = path.to_ascii_lowercase();
    if lower.ends_with("libflutter.so") {
        "embedder-engine"
    } else if lower.ends_with("libapp.so") {
        "snapshot-library"
    } else if lower.ends_with(".dex") {
        "dalvik-bytecode"
    } else if lower.ends_with(".so") {
        "native-library"
    } else if lower.ends_with("androidmanifest.xml") {
        "android-manifest"
    } else if lower.ends_with("resources.arsc") || lower.starts_with("res/") {
        "android-resources"
    } else if lower.contains(".bundle") || lower.ends_with(".js") {
        "javascript"
    } else {
        "file"
    }
}

struct AndroidEntry {
    path: String,
    occurrence_id: String,
    kind: String,
    format: String,
    artifact_id: Option<String>,
    sha256: Option<String>,
    encrypted: bool,
    limitations: Vec<Json>,
    node_missing: bool,
}

fn resolve_graph_evidence(record: &Json, index: usize) -> Result<Json, String> {
    if is_retained(record) {
        let id = record.get("evidence_id").and_then(|value| value.text()).unwrap_or("");
        let found = retained_session_evidence(id).ok_or_else(|| missing_retained_evidence(id, index))?;
        authenticate_graph_evidence(&found)?;
        return Ok(found);
    }
    authenticate_graph_evidence(record)?;
    Ok(record.clone())
}

fn retained_session_evidence(id: &str) -> Option<Json> {
    let empty = Json::Obj(crate::JsonObject::new());
    let value = crate::evidence_bundle::call("get_evidence_bundle", &empty).ok()?;
    let records = value.get("result").ok()?.get("records").ok()?.array().ok()?;
    records.iter().find(|record| {
        record.get("evidence_id").and_then(Json::text).ok() == Some(id)
    }).cloned()
}

fn missing_retained_evidence(id: &str, index: usize) -> String {
    let message = format!("Evidence {id} is not available from the selected source. Supply complete inline Evidence, re-run its producer, or select/import its bundle before using this reference.");
    let action = "Use an exact Evidence reference available from the selected source, supply the complete inline Evidence, re-run its producer, or select/import its Evidence bundle. reset_investigation clears retained records; close_binary preserves them.";
    obj(&[
        ("error", obj(&[
            ("code", s("evidence_integrity_mismatch")),
            ("category", s("integrity_mismatch")),
            ("message", s(&message)),
            ("retryable", Json::Bool(false)),
            ("remediation", obj(&[("action", s(action))])),
            ("details", obj(&[
                ("evidence_id", s(id)),
                ("reason", s("missing")),
                ("expected", s("Evidence available to the selected source")),
                ("actual", Json::Null),
                ("diagnostics", obj(&[("input_path", Json::Arr(vec![s("inventory_evidence"), n(index)]))])),
            ])),
        ])),
    ]).string()
}

fn authenticate_graph_evidence(record: &Json) -> Result<(), String> {
    let evidence_id = record.get("evidence_id").and_then(|value| value.text()).map_err(|_| "Evidence validation failed at evidence_id".to_string())?;
    let observed = evidence_semantic_id(record)?;
    if observed != evidence_id {
        return Err("Evidence semantic identifier does not match its record".into());
    }
    Ok(())
}

fn evidence_semantic_id(record: &Json) -> Result<String, String> {
    let names = [
        "subject", "provider", "analysis_profile", "predicate_type", "operation",
        "parameters", "raw_result", "normalized_result", "confidence", "authority",
        "environment", "limitations", "relationship_coverage", "locations", "evidence_links",
    ];
    for name in names {
        let value = record.get(name).map_err(|_| format!("Evidence validation failed at {name}"))?;
        if name == "subject" {
            value.get("identity").map_err(|_| "Evidence validation failed at subject.identity".to_string())?;
        }
    }
    // The identifier is derived by the one owner of the canonical Evidence
    // identity, so this verifier and the producer that published the record
    // read the same derivation.
    Ok(crate::evidence_bundle::evidence_id(record))
}

/// RFC 8785 object order and JavaScript number text. Evidence ids hash this
/// form; the published record keeps its schema order.
fn semantic_hex(value: &Json) -> String {
    hex(&sha256(canonical_json_text(value).as_bytes()))
}

fn canonical_json_text(value: &Json) -> String {
    canonical_json_value(value).string()
}

fn canonical_json_value(value: &Json) -> Json {
    match value {
        Json::Num(raw) => Json::Num(canonical_json_number(raw)),
        Json::Arr(items) => Json::Arr(items.iter().map(canonical_json_value).collect()),
        Json::Obj(fields) => {
            let mut map = BTreeMap::new();
            for (key, child) in fields.iter() {
                map.insert(key.clone(), canonical_json_value(child));
            }
            Json::Obj(map.into())
        }
        other => other.clone(),
    }
}

fn canonical_json_number(raw: &str) -> String {
    let Ok(value) = raw.parse::<f64>() else { return raw.to_owned() };
    if !value.is_finite() { return raw.to_owned(); }
    if value == 0.0 { return "0".into(); }
    let raw_short = value.to_string();
    let (mantissa, exponent) = match raw_short.find(['e', 'E']) {
        Some(index) => {
            let Ok(exponent) = raw_short[index + 1..].parse::<i32>() else { return raw.to_owned() };
            (&raw_short[..index], exponent)
        }
        None => (raw_short.as_str(), 0),
    };
    let negative = mantissa.starts_with('-');
    let unsigned = mantissa.strip_prefix('-').unwrap_or(mantissa);
    let decimal = unsigned.find('.').unwrap_or(unsigned.len());
    let mut digits: String = unsigned.chars().filter(|character| *character != '.').collect();
    let mut decimal_position = decimal as i32 + exponent;
    let leading = digits.bytes().take_while(|byte| *byte == b'0').count();
    digits.drain(..leading);
    decimal_position -= leading as i32;
    if digits.is_empty() { return "0".into(); }
    while digits.ends_with('0') && digits.len() > 1 { digits.pop(); }
    let sign = if negative { "-" } else { "" };
    if (-5..=21).contains(&decimal_position) {
        let body = if decimal_position <= 0 {
            format!("0.{}{}", "0".repeat((-decimal_position) as usize), digits)
        } else if decimal_position as usize >= digits.len() {
            format!("{}{}", digits, "0".repeat(decimal_position as usize - digits.len()))
        } else {
            let split = decimal_position as usize;
            format!("{}.{}", &digits[..split], &digits[split..])
        };
        format!("{sign}{body}")
    } else {
        let exponent = decimal_position - 1;
        let fraction = if digits.len() > 1 { format!(".{}", &digits[1..]) } else { String::new() };
        let exponent_text = if exponent >= 0 { format!("+{exponent}") } else { exponent.to_string() };
        format!("{sign}{}{fraction}e{exponent_text}", &digits[..1])
    }
}

fn android_inventory_pages(record: &Json) -> Result<Vec<Json>, String> {
    match record.get("operation").and_then(|value| value.text()).unwrap_or("") {
        "inventory_artifact" => Ok(vec![record.get("normalized_result").map_err(|_| "Inventory Evidence has no normalized_result".to_string())?.clone()]),
        "inspect_artifact" => {
            let steps = record.get("normalized_result")
                .and_then(|value| value.get("substeps"))
                .and_then(|value| value.array().map_err(|_| "Complete inspect_artifact Evidence must contain inventory substeps".to_string()))?;
            let mut pages = Vec::new();
            for step in steps {
                let evidence = step.get("evidence").map_err(|_| "inspect_artifact substep has no evidence".to_string())?;
                authenticate_graph_evidence(evidence)?;
                if evidence.get("operation").and_then(|value| value.text()).unwrap_or("") != "inventory_artifact" {
                    return Err("inspect_artifact substeps must contain inventory_artifact Evidence".into());
                }
                pages.push(evidence.get("normalized_result").map_err(|_| "inventory substep has no normalized_result".to_string())?.clone());
            }
            Ok(pages)
        }
        _ => Err("Inventory Evidence must come from inventory_artifact or inspect_artifact".into()),
    }
}

fn json_text<'a>(value: &'a Json, key: &str) -> &'a str {
    value.get(key).and_then(|item| item.text()).unwrap_or("")
}

fn json_array<'a>(value: &'a Json, key: &str) -> &'a [Json] {
    match value.get(key) {
        Ok(Json::Arr(items)) => items.as_slice(),
        _ => &[],
    }
}

fn json_number(value: &Json, key: &str) -> u64 {
    match value.get(key) {
        Ok(Json::Num(raw)) | Ok(Json::Str(raw)) => raw.parse().unwrap_or(0),
        _ => 0,
    }
}

fn project_android_inventory(records: &[Json], pages: &[Json]) -> Result<Json, String> {
    let first = &pages[0];
    let manifest = first.get("manifest").map_err(|_| "Inventory page has no manifest".to_string())?;
    let root_format = json_text(manifest, "root_format");
    if root_format != "apk" {
        return Err(format!("Android application projection requires APK inventory Evidence; the inventory root format is {root_format}. APK is chosen for a ZIP archive whose name ends in .apk."));
    }
    let root_sha = json_text(manifest, "root_sha256");
    let subject = records[0].get("subject").cloned().unwrap_or(Json::Null);
    let subject_sha = json_text(subject.get("identity").unwrap_or(&Json::Null), "sha256");
    if root_sha.len() != 64 || subject_sha != root_sha {
        return Err("Artifact inventory Evidence subject does not match its root digest".into());
    }
    let coverage = first.get("coverage").cloned().unwrap_or(Json::Null);
    let mut nodes = BTreeMap::<String, Json>::new();
    let mut occurrences = BTreeMap::<String, Json>::new();
    let mut edges = BTreeSet::<String>::new();
    let mut page_limitations = BTreeSet::<String>::new();
    for page in pages {
        obey_deadline()?;
        if page.get("manifest").ok() != Some(manifest) || page.get("coverage").ok() != Some(&coverage) {
            return Err("Inventory pages do not share one manifest and coverage declaration".into());
        }
        for node in json_array(page, "nodes") {
            let id = json_text(node, "artifact_id");
            if !id.is_empty() { nodes.entry(id.to_string()).or_insert_with(|| node.clone()); }
        }
        for occurrence in json_array(page, "occurrences") {
            let id = json_text(occurrence, "occurrence_id");
            if !id.is_empty() { occurrences.entry(id.to_string()).or_insert_with(|| occurrence.clone()); }
        }
        for edge in json_array(page, "edges") {
            let id = json_text(edge, "edge_id");
            if !id.is_empty() { edges.insert(id.to_string()); }
        }
        for limitation in json_array(page, "limitations") {
            if let Ok(text) = limitation.text() { page_limitations.insert(text.to_string()); }
        }
    }
    let counts_complete = nodes.len() as u64 == json_number(manifest, "node_count")
        && occurrences.len() as u64 == json_number(manifest, "occurrence_count")
        && edges.len() as u64 == json_number(manifest, "edge_count");
    let coverage_complete = counts_complete
        && json_text(&coverage, "scope") == "container-entries"
        && json_text(&coverage, "status") == "complete";
    let mut entries = Vec::new();
    let mut unresolved = Vec::new();
    for occurrence in occurrences.values() {
        let path = json_text(occurrence, "logical_path");
        if path.is_empty() || path == "." { continue; }
        let artifact_id = match occurrence.get("artifact_id") {
            Ok(Json::Str(value)) if !value.is_empty() => Some(value.clone()),
            Ok(Json::Null) | Err(_) => None,
            Ok(_) => None,
        };
        let mut entry = AndroidEntry {
            path: path.to_string(),
            occurrence_id: json_text(occurrence, "occurrence_id").to_string(),
            kind: json_text(occurrence, "entry_kind").to_string(),
            format: json_text(occurrence, "artifact_format").to_string(),
            artifact_id,
            sha256: None,
            encrypted: matches!(occurrence.get("encrypted"), Ok(Json::Bool(true))),
            limitations: json_array(occurrence, "limitations").to_vec(),
            node_missing: false,
        };
        if let Some(id) = entry.artifact_id.clone() {
            match nodes.get(&id) {
                Some(node) => entry.sha256 = Some(json_text(node, "sha256").to_string()),
                None => {
                    entry.node_missing = true;
                    unresolved.push(format!(
                        "Inventory occurrence {} references {id} ({}), whose node is outside the supplied pages. Its content SHA-256 and component classification remain unknown; the source Evidence retains the occurrence.",
                        Json::Str(entry.path.clone()).string(),
                        entry.format,
                    ));
                }
            }
        }
        entries.push(entry);
    }
    entries.sort_by(|left, right| left.path.cmp(&right.path).then(left.occurrence_id.cmp(&right.occurrence_id)));
    let mut unavailable = Vec::new();
    let mut files = Vec::new();
    for entry in &entries {
        if entry.artifact_id.is_none() {
            unavailable.push(android_unavailable(entry));
        } else if !entry.node_missing {
            if entry.kind == "file" || entry.kind == "slice" {
                files.push(android_component(entry));
            }
        }
    }
    let mut manifests = Vec::new();
    let mut resources = Vec::new();
    let mut dex = Vec::new();
    let mut classes = Vec::new();
    let mut native = Vec::new();
    let mut javascript = Vec::new();
    let mut signing = Vec::new();
    let mut walked = Vec::new();
    let mut component_walk = ComponentWalk { count_limited: false, depth_limited: false, nested_retained: false };
    for page in pages {
        collect_components(page, &mut walked, 0, &mut component_walk)?;
    }
    for component in &files {
        let path = json_text(component, "path");
        let format = json_text(component, "format");
        let family = component_family(path, &walked, &component_walk);
        if family == "android-manifest" { manifests.push(component.clone()); }
        if family == "android-resources" { resources.push(component.clone()); }
        if family == "dalvik-bytecode" { dex.push(component.clone()); }
        if android_suffix_path(path, "class") { classes.push(component.clone()); }
        if format == "elf" || android_jni_library_path(path, false) { native.push(component.clone()); }
        if format == "javascript-bundle" { javascript.push(component.clone()); }
        if android_v1_signing_path(path) { signing.push(component.clone()); }
    }
    let bridge = android_bridge_candidates(&dex, &classes, &native)?;
    let mut families = BTreeSet::new();
    if !dex.is_empty() { families.insert("dalvik-art"); }
    if !classes.is_empty() { families.insert("java-kotlin"); }
    if files.iter().any(|component| json_text(component, "format") == "elf") { families.insert("native"); }
    if files.iter().any(|component| json_text(component, "format") == "javascript-bundle") { families.insert("javascript"); }
    for component in &native {
        if let Some(family) = android_runtime_convention(json_text(component, "path")) { families.insert(family); }
    }
    let has_manifest = entries.iter().any(|entry| (entry.kind == "file" || entry.kind == "slice") && entry.path == "AndroidManifest.xml");
    let mut limitations = unresolved;
    limitations.extend(page_limitations);
    if !coverage_complete {
        limitations.push("Source inventory coverage is partial; absence is unknown.".into());
    }
    limitations.push("Manifest, resource, signing, and bytecode semantics require a dedicated Android provider; this projection reports exact inventory paths and hashes only.".into());
    limitations.push("Runtime families are inferred from inventory formats and paths; filename suffixes do not establish valid DEX or JVM class bytes.".into());
    limitations.push("Bridge candidates are path-based hypotheses, not decoded JNI declarations or observed runtime calls.".into());
    limitations.push("A bridge basis is inferred from the native path and is repeated for every managed component.".into());
    limitations.push("ZIP inventory cannot see the APK Signing Block, so an empty signing array does not mean the APK is unsigned.".into());
    if !has_manifest {
        limitations.push("No root AndroidManifest.xml occurrence was observed. The APK family comes from the .apk suffix of a ZIP archive, so these bytes may not be an APK.".into());
    }
    if json_text(&bridge.1, "status") == "partial" {
        limitations.push(format!(
            "Bridge candidate pairs exceeded the projection safety budget; {} hypotheses are omitted. Component arrays still include every component from the supplied inventory pages.",
            json_number(&bridge.1, "omitted_candidates"),
        ));
    }
    if !unavailable.is_empty() {
        limitations.push("Some inventoried occurrences have no authenticated content identity. Their paths and limitations are retained in unavailable_components; component absence is unknown.".into());
    }
    let mut source_ids = records.iter().map(|record| json_text(record, "evidence_id").to_string()).collect::<Vec<_>>();
    source_ids.sort();
    source_ids.dedup();
    let components = obj(&[
        ("manifests", Json::Arr(manifests)),
        ("resources", Json::Arr(resources)),
        ("dex", Json::Arr(dex)),
        ("jvm_classes", Json::Arr(classes)),
        ("native_libraries", Json::Arr(native)),
        ("javascript", Json::Arr(javascript)),
        ("signing", Json::Arr(signing)),
    ]);
    let coverage_status = if coverage_complete && json_text(&bridge.1, "status") == "complete" && unavailable.is_empty() {
        "complete-within-inventory"
    } else {
        "partial"
    };
    let normalized = obj(&[
        ("root_sha256", s(root_sha)),
        ("root_format", s("apk")),
        ("source_evidence_ids", Json::Arr(source_ids.iter().map(|id| s(id)).collect())),
        ("components", components),
        ("unavailable_components", Json::Arr(unavailable)),
        ("runtime_families", Json::Arr(families.into_iter().map(s).collect())),
        ("bridge_candidates", Json::Arr(bridge.0)),
        ("bridge_candidate_coverage", bridge.1),
        ("coverage", obj(&[
            ("status", s(coverage_status)),
            ("inventory_complete", Json::Bool(counts_complete)),
        ])),
        ("limitations", Json::Arr(limitations.iter().map(|value| s(value)).collect())),
    ]);
    let projection_id = format!("adp_{}", semantic_hex(&normalized));
    let normalized = obj(&[
        ("projection_id", s(&projection_id)),
        ("root_sha256", normalized.get("root_sha256")?.clone()),
        ("root_format", normalized.get("root_format")?.clone()),
        ("source_evidence_ids", normalized.get("source_evidence_ids")?.clone()),
        ("components", normalized.get("components")?.clone()),
        ("unavailable_components", normalized.get("unavailable_components")?.clone()),
        ("runtime_families", normalized.get("runtime_families")?.clone()),
        ("bridge_candidates", normalized.get("bridge_candidates")?.clone()),
        ("bridge_candidate_coverage", normalized.get("bridge_candidate_coverage")?.clone()),
        ("coverage", normalized.get("coverage")?.clone()),
        ("limitations", normalized.get("limitations")?.clone()),
    ]);
    android_evidence(records, &subject, &source_ids, normalized, &limitations)
}

fn android_component(entry: &AndroidEntry) -> Json {
    obj(&[
        ("path", s(&entry.path)),
        ("artifact_id", s(entry.artifact_id.as_deref().unwrap_or(""))),
        ("sha256", s(entry.sha256.as_deref().unwrap_or(""))),
        ("format", s(&entry.format)),
    ])
}

fn android_unavailable(entry: &AndroidEntry) -> Json {
    obj(&[
        ("path", s(&entry.path)),
        ("artifact_id", Json::Null),
        ("sha256", Json::Null),
        ("format", s(&entry.format)),
        ("encrypted", Json::Bool(entry.encrypted)),
        ("limitations", Json::Arr(entry.limitations.clone())),
    ])
}

fn android_manifest_path(path: &str) -> bool {
    path == "AndroidManifest.xml" || path.ends_with("/AndroidManifest.xml")
}

fn android_resource_path(path: &str) -> bool {
    path == "resources.arsc" || path.ends_with("/resources.arsc")
}

fn android_suffix_path(path: &str, suffix: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    let leaf = lower.rsplit('/').next().unwrap_or(&lower);
    leaf.len() > suffix.len() + 1 && leaf.ends_with(&format!(".{suffix}")) && !leaf[..leaf.len() - suffix.len() - 1].is_empty()
}

fn android_jni_library_path(path: &str, require_lib_prefix: bool) -> bool {
    let lower = path.to_ascii_lowercase();
    let parts: Vec<&str> = lower.split('/').collect();
    if parts.len() < 3 { return false; }
    let tail = &parts[parts.len() - 3..];
    tail[0] == "lib" && !tail[1].is_empty() && tail[2].ends_with(".so") && tail[2].len() > 3
        && (!require_lib_prefix || (tail[2].starts_with("lib") && tail[2].len() > 6))
}

fn android_v1_signing_path(path: &str) -> bool {
    let Some(name) = path.strip_prefix("META-INF/") else { return false };
    if name.contains('/') { return false; }
    path == "META-INF/MANIFEST.MF" || name.ends_with(".SF") || name.ends_with(".RSA") || name.ends_with(".DSA") || name.ends_with(".EC")
}

fn android_runtime_convention(path: &str) -> Option<&'static str> {
    let segments: Vec<String> = path.split('/').map(|segment| segment.to_lowercase()).collect();
    for (index, segment) in segments.iter().enumerate() {
        if index + 1 != segments.len() && !segment.ends_with(".framework") { continue; }
        if ["react.framework", "reactnative.framework", "libreactnative.so", "libreactnativejni.so", "libhermes_executor.so", "libhermes.so", "hermes.framework"].contains(&segment.as_str()) {
            return Some("react-native");
        }
        if ["libflutter.so", "flutter.framework"].contains(&segment.as_str()) { return Some("flutter"); }
        if ["libunity.so", "unityframework.framework"].contains(&segment.as_str()) { return Some("unity"); }
    }
    None
}

fn android_bridge_basis(path: &str) -> &'static str {
    match android_runtime_convention(path) {
        Some("react-native") => "react-native-convention",
        Some("flutter") => "flutter-convention",
        Some("unity") => "unity-convention",
        _ if android_jni_library_path(path, true) => "jni-library-convention",
        _ => "managed-and-native-content",
    }
}

fn android_bridge_candidates(dex: &[Json], classes: &[Json], native: &[Json]) -> Result<(Vec<Json>, Json), String> {
    let mut managed = dex.to_vec();
    managed.extend(classes.iter().cloned());
    let total = (managed.len() as u64).saturating_mul(native.len() as u64);
    let mut candidates = Vec::new();
    let mut estimated = 2usize;
    let emit_all = {
        let mut full = 2usize.saturating_add(total.saturating_sub(1) as usize);
        for left in &managed {
            for right in native {
                full = full.saturating_add(android_candidate_bytes(json_text(left, "path"), right));
            }
        }
        full <= 2 * 1024 * 1024
    };
    'pairs: for left in &managed {
        for right in native {
            let bytes = android_candidate_bytes(json_text(left, "path"), right);
            let additional = bytes.saturating_add(if candidates.is_empty() { 0 } else { 1 });
            if !emit_all && estimated.saturating_add(additional) > 2 * 1024 * 1024 { break 'pairs; }
            candidates.push(obj(&[
                ("managed_path", s(json_text(left, "path"))),
                ("native_path", s(json_text(right, "path"))),
                ("basis", s(android_bridge_basis(json_text(right, "path")))),
            ]));
            estimated = estimated.saturating_add(additional);
        }
    }
    let omitted = total.saturating_sub(candidates.len() as u64);
    let coverage = obj(&[
        ("status", s(if omitted == 0 { "complete" } else { "partial" })),
        ("total_candidates", n(total)),
        ("emitted_candidates", n(candidates.len() as u64)),
        ("omitted_candidates", n(omitted)),
    ]);
    Ok((candidates, coverage))
}

fn android_candidate_bytes(managed_path: &str, native: &Json) -> usize {
    let empty = obj(&[
        ("managed_path", s("")),
        ("native_path", s(json_text(native, "path"))),
        ("basis", s(android_bridge_basis(json_text(native, "path")))),
    ]).string().len().saturating_sub(2);
    empty.saturating_add(Json::Str(managed_path.to_string()).string().len())
}

fn android_evidence(records: &[Json], subject: &Json, source_ids: &[String], normalized: Json, limitations: &[String]) -> Result<Json, String> {
    let provider = obj(&[
        ("id", s("rea-android-application")),
        ("name", s("REA Android application workflows")),
        ("version", s("1")),
    ]);
    let parameters = obj(&[("inventory_evidence_ids", Json::Arr(source_ids.iter().map(|id| s(id)).collect()))]);
    let limits = Json::Arr(limitations.iter().map(|value| s(value)).collect());
    let links = Json::Arr(source_ids.iter().map(|id| s(id)).collect());
    let _ = records;
    // The identifier is the canonical digest of the record's own semantic
    // fields. Sealing the record here keeps this producer and the verifier
    // that reads the record back on one derivation.
    Ok(crate::evidence_bundle::seal_evidence_record(obj(&[
        ("evidence_format", n(2)),
        ("subject", subject.clone()),
        ("provider", provider),
        ("analysis_profile", Json::Null),
        ("predicate_type", s("rea.android-application-graph")),
        ("operation", s("project_android_application_graph")),
        ("parameters", parameters),
        ("raw_result", Json::Null),
        ("normalized_result", normalized),
        ("confidence", s("inferred")),
        ("authority", s("analyst-inference")),
        ("environment", Json::Null),
        ("limitations", limits),
        ("relationship_coverage", Json::Null),
        ("locations", Json::Arr(Vec::new())),
        ("evidence_links", links),
    ])))
}

fn read_bounded(path: &str) -> Result<(Vec<u8>, String), String> {
    if path.is_empty() {
        return Err("path is empty".into());
    }
    let file_path = Path::new(path);
    if !file_path.is_file() {
        return Err(format!("APK path is not a file: {path}"));
    }
    let mut file = File::open(file_path).map_err(|error| format!("Failed to open {path}: {error}"))?;
    let length = file.metadata().map_err(|error| format!("Failed to read {path}: {error}"))?.len();
    if length > MAX_APK {
        return Err(format!("APK {path} exceeds 512 MiB"));
    }
    let bytes = match read_capped(&mut file, MAX_APK, path)? {
        CappedRead::Bytes(bytes) => bytes,
        CappedRead::Exceeded => return Err(format!("APK {path} exceeds 512 MiB")),
    };
    let digest = hex(&sha256(&bytes));
    Ok((bytes, digest))
}

#[derive(Debug)]
enum CappedRead {
    Bytes(Vec<u8>),
    Exceeded,
}

fn read_capped(file: &mut File, cap: u64, label: &str) -> Result<CappedRead, String> {
    let mut bytes = Vec::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        obey_deadline()?;
        let read = file.read(&mut buffer).map_err(|error| format!("Failed to read {label}: {error}"))?;
        if read == 0 {
            break;
        }
        if (bytes.len() as u64).saturating_add(read as u64) > cap {
            return Ok(CappedRead::Exceeded);
        }
        bytes.extend_from_slice(&buffer[..read]);
    }
    Ok(CappedRead::Bytes(bytes))
}

fn detail_choice<'a>(map: &'a BTreeMap<String, Json>, default: &'a str) -> Result<&'a str, String> {
    match map.get("detail") {
        None => Ok(default),
        Some(Json::Str(value)) if value == "complete" || value == "summary" => Ok(value),
        Some(_) => Err("detail must be complete or summary".into()),
    }
}

fn file_envelope(operation: &str, path: &str, digest: &str, notes: &[String], result: Json) -> Json {
    obj(&[
        ("operation", s(operation)),
        ("subject", obj(&[("path", s(path)), ("sha256", s(digest)), ("format", s("apk"))])),
        ("limitations", Json::Arr(notes.iter().cloned().map(s).collect())),
        ("normalized_result", result),
    ])
}

fn row_allows(row: &Json, key: &str, expected: Option<&str>) -> bool {
    expected.map(|expected| row.get(key).and_then(|value| value.text()).ok() == Some(expected)).unwrap_or(true)
}

fn list_allows(row: &Json, key: &str, expected: Option<&[String]>) -> bool {
    match expected {
        None => true,
        Some(expected) => row.get(key).and_then(|value| value.text()).ok().is_some_and(|text| expected.iter().any(|item| item == text)),
    }
}

fn id_kept(row: &Json, key: &str, ids: &BTreeSet<String>) -> bool {
    row.get(key).and_then(|value| value.text()).ok().is_some_and(|text| ids.contains(text))
}

fn jni_symbols(class_name: &str, method_name: &str, descriptor: &str) -> Vec<String> {
    jni_binding_names(class_name, method_name, descriptor, false)
}

fn jni_binding_names(class_name: &str, method_name: &str, descriptor: &str, overloaded: bool) -> Vec<String> {
    let Some(class) = jni_escape(class_name, true) else { return Vec::new() };
    let Some(method) = jni_escape(method_name, false) else { return Vec::new() };
    let args = descriptor.split(')').next().unwrap_or(descriptor);
    // A failed argument escape blocks the short name too: no library search is performed.
    let Some(escaped_args) = jni_escape(args.trim_start_matches('('), false) else { return Vec::new() };
    let short = format!("Java_{class}_{method}");
    if !overloaded {
        return vec![short];
    }
    let long = format!("{short}__{escaped_args}");
    if long == short { vec![short] } else { vec![long] }
}

fn library_selected(name: &str, abi_filter: Option<&[String]>, path_filter: Option<&[String]>) -> bool {
    if !(name.starts_with("lib/") && name.ends_with(".so") && !name.contains("..")) {
        return false;
    }
    let abi = name.split('/').nth(1).unwrap_or("");
    text_allows(abi, abi_filter) && text_allows(name, path_filter)
}

fn text_allows(text: &str, expected: Option<&[String]>) -> bool {
    match expected {
        None => true,
        Some(expected) => expected.iter().any(|item| item == text),
    }
}

fn find_within(haystack: &[u8], needle: &[u8]) -> Result<Option<usize>, String> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return Ok(None);
    }
    let mut offset = 0usize;
    while offset < haystack.len() {
        obey_deadline()?;
        let end = offset.saturating_add(65_536).min(haystack.len());
        let window_end = end.saturating_add(needle.len().saturating_sub(1)).min(haystack.len());
        if let Some(at) = find_bytes(&haystack[offset..window_end], needle) {
            return Ok(Some(offset + at));
        }
        if window_end == haystack.len() {
            break;
        }
        offset = end;
    }
    Ok(None)
}

fn jni_escape(text: &str, class_name: bool) -> Option<String> {
    let mut out = String::new();
    // The assembled symbol places '_' before this component, so a leading 0-3 is already past an underscore.
    let mut follows_underscore = true;
    for ch in text.chars() {
        if ch.is_ascii_alphanumeric() {
            if follows_underscore && matches!(ch, '0' | '1' | '2' | '3') {
                return None;
            }
            out.push(ch);
            follows_underscore = false;
            continue;
        }
        follows_underscore = false;
        match ch {
            '_' => out.push_str("_1"),
            ';' => out.push_str("_2"),
            '[' => out.push_str("_3"),
            '/' => {
                out.push('_');
                follows_underscore = true;
            }
            '.' if class_name => {
                out.push('_');
                follows_underscore = true;
            }
            ch => {
                let mut units = [0u16; 2];
                for unit in ch.encode_utf16(&mut units) {
                    out.push_str(&format!("_0{unit:04x}"));
                }
            }
        }
    }
    Some(out)
}

const MAX_SIGNATURE_ROWS: usize = 64;
const MAX_CERTIFICATES: usize = 32;
const MAX_CERTIFICATE_BYTES: usize = 256 * 1024;
const MAX_DIGEST_ROWS: usize = 64;
const MAX_LINEAGE_NODES: usize = 64;
const MAX_BLOCK_PAIRS: usize = 64;
const CONTENT_CHUNK: usize = 1024 * 1024;
const MAX_EXPORT_NAME_BYTES: usize = 1024 * 1024;

struct Export { name: String, value: u64, index: usize }

struct ElfInfo {
    bits: usize,
    byte_order: &'static str,
    architecture: String,
    exports: Vec<Export>,
    jni_on_load: bool,
    table_count: usize,
    table_entries: usize,
    name_bytes: usize,
    failure: Option<String>,
}

fn elf_library(bytes: &[u8]) -> ElfInfo {
    let mut info = ElfInfo {
        bits: 0,
        byte_order: "unknown",
        architecture: "unknown".into(),
        exports: Vec::new(),
        jni_on_load: false,
        table_count: 0,
        table_entries: 0,
        name_bytes: 0,
        failure: None,
    };
    if bytes.len() < 64 || &bytes[0..4] != b"\x7fELF" {
        info.failure = Some("library is not an ELF image".into());
        return info;
    }
    info.bits = if bytes[4] == 2 { 64 } else if bytes[4] == 1 { 32 } else { 0 };
    if bytes[5] != 1 {
        info.byte_order = "other";
        info.failure = Some("library byte order is not little-endian".into());
        return info;
    }
    info.byte_order = "little";
    if info.bits == 0 {
        info.failure = Some("library class is not 32-bit or 64-bit".into());
        return info;
    }
    let machine = u16::from_le_bytes(bytes[18..20].try_into().unwrap());
    info.architecture = match machine {
        3 => "x86".into(),
        40 => "arm".into(),
        62 => "x86-64".into(),
        183 => "aarch64".into(),
        other => format!("machine-{other}"),
    };
    let (shoff, shentsize, mut shnum) = if info.bits == 64 {
        (le_usize(bytes, 40, 8).unwrap_or(0), le_usize(bytes, 58, 2).unwrap_or(0), le_usize(bytes, 60, 2).unwrap_or(0))
    } else {
        (le_usize(bytes, 32, 4).unwrap_or(0), le_usize(bytes, 46, 2).unwrap_or(0), le_usize(bytes, 48, 2).unwrap_or(0))
    };
    let min_header = if info.bits == 64 { 64 } else { 40 };
    if shnum == 0 && shoff != 0 && shentsize >= min_header {
        let size_at = if info.bits == 64 { 32 } else { 20 };
        if let Some(extended) = le_usize(bytes, shoff.saturating_add(size_at), if info.bits == 64 { 8 } else { 4 }) {
            if (1..=4096).contains(&extended) {
                shnum = extended;
            }
        }
    }
    let mut saw_symbol_table = false;
    let mut section_failure = None;
    if shnum == 0 && shoff == 0 {
        // A stripped image has no section header table. Dynamic symbols are the fallback.
    } else if shentsize < min_header || shentsize > 1024 || shnum > 4096 {
        section_failure = Some("section headers are outside the image".into());
    } else if shnum.checked_mul(shentsize).and_then(|span| shoff.checked_add(span)).map(|end| end > bytes.len()).unwrap_or(true) {
        section_failure = Some("section headers are outside the image".into());
    } else {
        for index in 0..shnum {
            let Some(at) = shoff.checked_add(index.saturating_mul(shentsize)) else {
                section_failure = Some("section headers are outside the image".into());
                break;
            };
            if at.checked_add(min_header).map(|end| end > bytes.len()).unwrap_or(true) {
                section_failure = Some("section headers are outside the image".into());
                break;
            }
            let Some(kind) = le_u32(bytes, at + 4) else {
                section_failure = Some("section header is truncated".into());
                break;
            };
            // Type 11 is the dynamic symbol table. Type 2 is the link-editing table and is not a runtime export source.
            if kind == 11 {
                saw_symbol_table = true;
                info.table_count += 1;
                if let Err(error) = read_symbols(bytes, at, info.bits, &mut info) {
                    section_failure = Some(error);
                    break;
                }
            }
        }
    }
    if !saw_symbol_table {
        match dynamic_exports(bytes, info.bits, &mut info) {
            Ok(true) => {}
            Ok(false) => {
                info.failure = Some(section_failure.unwrap_or_else(|| "no section symbol table and no dynamic symbol table".into()));
            }
            Err(error) => info.failure = Some(section_failure.unwrap_or(error)),
        }
    } else if let Some(error) = section_failure {
        info.failure = Some(error);
    }
    info.jni_on_load = info.exports.iter().any(|export| export.name == "JNI_OnLoad");
    info
}

fn read_symbols(bytes: &[u8], section: usize, bits: usize, info: &mut ElfInfo) -> Result<(), String> {
    let min_entry = if bits == 64 { 24 } else { 16 };
    let (offset, size, link, entsize) = if bits == 64 {
        (
            le_usize(bytes, section + 24, 8).ok_or("symbol table is outside the image")?,
            le_usize(bytes, section + 32, 8).ok_or("symbol table is outside the image")?,
            le_usize(bytes, section + 40, 4).ok_or("symbol table is outside the image")?,
            le_usize(bytes, section + 56, 8).ok_or("symbol table is outside the image")?,
        )
    } else {
        (
            le_usize(bytes, section + 16, 4).ok_or("symbol table is outside the image")?,
            le_usize(bytes, section + 20, 4).ok_or("symbol table is outside the image")?,
            le_usize(bytes, section + 24, 4).ok_or("symbol table is outside the image")?,
            le_usize(bytes, section + 36, 4).ok_or("symbol table is outside the image")?,
        )
    };
    if entsize < min_entry || size / entsize > 100_000 || offset.checked_add(size).map(|end| end > bytes.len()).unwrap_or(true) {
        return Err("symbol table is outside the image".into());
    }
    let strtab = string_section(bytes, link, bits)?;
    let count = size / entsize;
    info.table_entries += count;
    for index in 0..count {
        if info.exports.len() >= 10_000 {
            return Err("symbol table exceeds 10000 exports".into());
        }
        let Some(at) = offset.checked_add(index.saturating_mul(entsize)) else {
            return Err("symbol table is outside the image".into());
        };
        if at.checked_add(min_entry).map(|end| end > bytes.len()).unwrap_or(true) {
            return Err("symbol table is outside the image".into());
        }
        if index % 256 == 0 {
            obey_deadline()?;
        }
        let name_at = le_usize(bytes, at, 4).ok_or("symbol table is outside the image")?;
        let (info_byte, other, shndx, value) = if bits == 64 {
            (bytes[at + 4], bytes[at + 5], le_u16(bytes, at + 6).unwrap_or(0), le_u64(bytes, at + 8).unwrap_or(0))
        } else {
            (bytes[at + 12], bytes[at + 13], le_u16(bytes, at + 14).unwrap_or(0), le_u32(bytes, at + 4).unwrap_or(0) as u64)
        };
        if !external_symbol(info_byte, other, shndx) {
            continue;
        }
        let name = match take_symbol_name(strtab, name_at, &mut info.name_bytes) {
            Ok(Some(name)) => name,
            Ok(None) => continue,
            Err(error) => return Err(error),
        };
        info.exports.push(Export { name, value, index });
    }
    Ok(())
}

fn external_symbol(info_byte: u8, other: u8, shndx: u16) -> bool {
    if shndx == 0 {
        return false;
    }
    let type_bits = info_byte & 0x0f;
    let binding = info_byte >> 4;
    // Runtime exports are global or weak functions. Objects, locals, and other types are not JNI entry points.
    if type_bits != 2 || binding == 0 {
        return false;
    }
    let visibility = other & 0x03;
    visibility != 1 && visibility != 2
}

fn string_section(bytes: &[u8], index: usize, bits: usize) -> Result<&[u8], String> {
    if bytes.len() < 64 {
        return Err("string table header is truncated".into());
    }
    let (shoff, shentsize, shnum) = if bits == 64 {
        (le_usize(bytes, 40, 8).unwrap_or(0), le_usize(bytes, 58, 2).unwrap_or(0), le_usize(bytes, 60, 2).unwrap_or(0))
    } else {
        (le_usize(bytes, 32, 4).unwrap_or(0), le_usize(bytes, 46, 2).unwrap_or(0), le_usize(bytes, 48, 2).unwrap_or(0))
    };
    let min_header = if bits == 64 { 64 } else { 40 };
    if index >= shnum || shentsize < min_header {
        return Err("symbol string table is missing".into());
    }
    let section = shoff.checked_add(index.checked_mul(shentsize).ok_or("symbol string table is missing")?).ok_or("symbol string table is missing")?;
    if section.checked_add(min_header).map(|end| end > bytes.len()).unwrap_or(true) {
        return Err("symbol string table is outside the image".into());
    }
    let (offset, size) = if bits == 64 {
        (le_usize(bytes, section + 24, 8).ok_or("symbol string table is outside the image")?, le_usize(bytes, section + 32, 8).ok_or("symbol string table is outside the image")?)
    } else {
        (le_usize(bytes, section + 16, 4).ok_or("symbol string table is outside the image")?, le_usize(bytes, section + 20, 4).ok_or("symbol string table is outside the image")?)
    };
    let end = offset.checked_add(size).ok_or("symbol string table is outside the image")?;
    bytes.get(offset..end).ok_or_else(|| "symbol string table is outside the image".into())
}

fn le_u16(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(bytes.get(at..at.checked_add(2)?)?.try_into().ok()?))
}
fn le_u32(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(at..at.checked_add(4)?)?.try_into().ok()?))
}
fn le_u64(bytes: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(bytes.get(at..at.checked_add(8)?)?.try_into().ok()?))
}
fn le_usize(bytes: &[u8], at: usize, width: usize) -> Option<usize> {
    let value = match width {
        2 => le_u16(bytes, at)? as u64,
        4 => le_u32(bytes, at)? as u64,
        8 => le_u64(bytes, at)?,
        _ => return None,
    };
    usize::try_from(value).ok()
}

fn dynamic_exports(bytes: &[u8], bits: usize, info: &mut ElfInfo) -> Result<bool, String> {
    let (phoff, phentsize, phnum) = if bits == 64 {
        (le_usize(bytes, 32, 8).unwrap_or(0), le_usize(bytes, 54, 2).unwrap_or(0), le_usize(bytes, 56, 2).unwrap_or(0))
    } else {
        (le_usize(bytes, 28, 4).unwrap_or(0), le_usize(bytes, 42, 2).unwrap_or(0), le_usize(bytes, 44, 2).unwrap_or(0))
    };
    let min_phdr = if bits == 64 { 56 } else { 32 };
    if phnum == 0 || phentsize < min_phdr || phnum > 4096 {
        return Ok(false);
    }
    let ph_end = phoff.checked_add(phnum.checked_mul(phentsize).ok_or("program headers are outside the image")?).ok_or("program headers are outside the image")?;
    if ph_end > bytes.len() {
        return Err("program headers are outside the image".into());
    }
    struct Load { offset: u64, vaddr: u64, filesz: u64 }
    let mut loads = Vec::new();
    let mut dynamic: Option<(usize, usize)> = None;
    for index in 0..phnum {
        let at = phoff + index * phentsize;
        let kind = le_u32(bytes, at).unwrap_or(0);
        let (offset, vaddr, filesz) = if bits == 64 {
            (le_u64(bytes, at + 8).unwrap_or(0), le_u64(bytes, at + 16).unwrap_or(0), le_u64(bytes, at + 32).unwrap_or(0))
        } else {
            (le_u32(bytes, at + 4).unwrap_or(0) as u64, le_u32(bytes, at + 8).unwrap_or(0) as u64, le_u32(bytes, at + 16).unwrap_or(0) as u64)
        };
        if kind == 1 {
            loads.push(Load { offset, vaddr, filesz });
        } else if kind == 2 {
            let start = usize::try_from(offset).map_err(|_| "dynamic segment is outside the image".to_string())?;
            let size = usize::try_from(filesz).map_err(|_| "dynamic segment is outside the image".to_string())?;
            let end = start.checked_add(size).ok_or("dynamic segment is outside the image")?;
            if end > bytes.len() {
                return Err("dynamic segment is outside the image".into());
            }
            dynamic = Some((start, end));
        }
    }
    let Some((start, end)) = dynamic else { return Ok(false) };
    let step = if bits == 64 { 16 } else { 8 };
    let mut sym_addr = None;
    let mut str_addr = None;
    let mut str_size = None;
    let mut syment = None;
    let mut hash_addr = None;
    let mut gnu_addr = None;
    let mut at = start;
    let mut seen = 0usize;
    while at + step <= end && seen < 4096 {
        seen += 1;
        let (tag, val) = if bits == 64 {
            (le_u64(bytes, at).unwrap_or(1), le_u64(bytes, at + 8).unwrap_or(0))
        } else {
            (le_u32(bytes, at).unwrap_or(1) as u64, le_u32(bytes, at + 4).unwrap_or(0) as u64)
        };
        match tag {
            0 => break,
            4 => hash_addr = Some(val),
            5 => str_addr = Some(val),
            6 => sym_addr = Some(val),
            10 => str_size = Some(val),
            11 => syment = Some(val),
            0x6fff_fef5 => gnu_addr = Some(val),
            _ => {}
        }
        at += step;
    }
    let map_addr = |addr: u64| -> Result<usize, String> {
        for load in &loads {
            if addr >= load.vaddr && addr - load.vaddr < load.filesz {
                let delta = (addr - load.vaddr) as usize;
                return load.offset.checked_add(delta as u64).and_then(|value| usize::try_from(value).ok()).ok_or_else(|| "dynamic address is outside the image".into());
            }
        }
        Err("dynamic address is outside a load segment".into())
    };
    let (Some(sym_addr), Some(str_addr), Some(str_size)) = (sym_addr, str_addr, str_size) else {
        return Err("dynamic symbol table is incomplete".into());
    };
    let expect = if bits == 64 { 24u64 } else { 16 };
    if syment.unwrap_or(expect) != expect {
        return Err("dynamic symbol entry size is not the ELF class size".into());
    }
    let sym_off = map_addr(sym_addr)?;
    let str_off = map_addr(str_addr)?;
    let str_len = usize::try_from(str_size).map_err(|_| "dynamic string table is outside the image".to_string())?;
    let str_end = str_off.checked_add(str_len).ok_or("dynamic string table is outside the image")?;
    let strtab = bytes.get(str_off..str_end).ok_or("dynamic string table is outside the image")?;
    let count = if let Some(addr) = hash_addr {
        let at = map_addr(addr)?;
        let nchain = le_u32(bytes, at + 4).ok_or("dynamic hash table is truncated")? as usize;
        if nchain > 100_000 {
            return Err("dynamic symbol table exceeds 100000 entries".into());
        }
        nchain
    } else if let Some(addr) = gnu_addr {
        gnu_symbol_count(bytes, map_addr(addr)?, bits == 64)?
    } else {
        return Err("dynamic symbol count is not declared".into());
    };
    info.table_count += 1;
    info.table_entries += count;
    let entsize = expect as usize;
    for index in 0..count {
        if info.exports.len() >= 10_000 {
            return Err("symbol table exceeds 10000 exports".into());
        }
        let at = sym_off.checked_add(index.checked_mul(entsize).ok_or("dynamic symbol table is outside the image")?).ok_or("dynamic symbol table is outside the image")?;
        if at.checked_add(entsize).map(|end| end > bytes.len()).unwrap_or(true) {
            return Err("dynamic symbol table is outside the image".into());
        }
        if index % 256 == 0 {
            obey_deadline()?;
        }
        let name_at = le_usize(bytes, at, 4).unwrap_or(0);
        let (info_byte, other, shndx, value) = if bits == 64 {
            (bytes[at + 4], bytes[at + 5], le_u16(bytes, at + 6).unwrap_or(0), le_u64(bytes, at + 8).unwrap_or(0))
        } else {
            (bytes[at + 12], bytes[at + 13], le_u16(bytes, at + 14).unwrap_or(0), le_u32(bytes, at + 4).unwrap_or(0) as u64)
        };
        if !external_symbol(info_byte, other, shndx) {
            continue;
        }
        let name = match take_symbol_name(strtab, name_at, &mut info.name_bytes) {
            Ok(Some(name)) => name,
            Ok(None) => continue,
            Err(error) => return Err(error),
        };
        info.exports.push(Export { name, value, index });
    }
    Ok(true)
}

fn gnu_symbol_count(bytes: &[u8], at: usize, class_64: bool) -> Result<usize, String> {
    let nbuckets = le_u32(bytes, at).ok_or("gnu hash is truncated")? as usize;
    let symoffset = le_u32(bytes, at + 4).ok_or("gnu hash is truncated")? as usize;
    let bloom_size = le_u32(bytes, at + 8).ok_or("gnu hash is truncated")? as usize;
    if nbuckets > 100_000 || bloom_size > 100_000 || symoffset > 100_000 {
        return Err("gnu hash exceeds the symbol budget".into());
    }
    let bloom_width = if class_64 { 8 } else { 4 };
    let buckets = at.checked_add(16).and_then(|base| base.checked_add(bloom_size.checked_mul(bloom_width)?)).ok_or("gnu hash is truncated")?;
    let chain = buckets.checked_add(nbuckets.checked_mul(4).ok_or("gnu hash is truncated")?).ok_or("gnu hash is truncated")?;
    if buckets.checked_add(nbuckets.saturating_mul(4)).map(|end| end > bytes.len()).unwrap_or(true) {
        return Err("gnu hash is truncated".into());
    }
    let mut max_index = symoffset;
    for index in 0..nbuckets {
        if index % 256 == 0 {
            obey_deadline()?;
        }
        let bucket = le_u32(bytes, buckets + index * 4).unwrap_or(0) as usize;
        if bucket < symoffset {
            continue;
        }
        let mut symbol = bucket;
        loop {
            if symbol % 256 == 0 {
                obey_deadline()?;
            }
            if symbol > 100_000 {
                return Err("gnu hash exceeds the symbol budget".into());
            }
            let chain_at = chain.checked_add(symbol.checked_sub(symoffset).ok_or("gnu hash is truncated")?.checked_mul(4).ok_or("gnu hash is truncated")?).ok_or("gnu hash is truncated")?;
            let word = le_u32(bytes, chain_at).ok_or("gnu hash chain is truncated")?;
            max_index = max_index.max(symbol + 1);
            if word & 1 == 1 {
                break;
            }
            symbol += 1;
        }
    }
    Ok(max_index)
}

fn take_symbol_name(bytes: &[u8], at: usize, used: &mut usize) -> Result<Option<String>, String> {
    let Some(rest) = bytes.get(at..) else { return Ok(None) };
    let room = MAX_EXPORT_NAME_BYTES.saturating_sub(*used);
    let mut end = 0usize;
    let limit = rest.len().min(room.saturating_add(1));
    while end < limit && rest[end] != 0 {
        end += 1;
    }
    if end == 0 {
        return Ok(None);
    }
    let terminated = end < rest.len() && rest[end] == 0;
    if end > room || (!terminated && end != rest.len()) {
        return Err("symbol names exceed the byte budget".into());
    }
    let text = match std::str::from_utf8(&rest[..end]) {
        Ok(text) => text,
        Err(_) => return Ok(None),
    };
    *used = used.saturating_add(text.len());
    Ok(Some(text.to_string()))
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|window| window == needle)
}

struct SigningBlock { start: usize, central: usize, eocd: usize, pairs: Vec<BlockPair> }
struct BlockPair { id: u32, value: Vec<u8> }

fn signing_block(bytes: &[u8]) -> Result<Option<SigningBlock>, String> {
    let eocd = find_eocd(bytes)?;
    let central = u32_zip(bytes, eocd + 16)? as usize;
    if central > bytes.len() || central > eocd {
        return Err("ZIP central directory offset is outside the archive".into());
    }
    if central < 32 {
        return Ok(None);
    }
    let magic_at = central - 16;
    if bytes.get(magic_at..central) != Some(b"APK Sig Block 42") {
        return Ok(None);
    }
    let size_u64 = le_u64(bytes, central - 24).ok_or("APK signing block size is truncated")?;
    if size_u64 < 24 || size_u64 > bytes.len() as u64 {
        return Err("APK signing block size is inconsistent".into());
    }
    let size = size_u64 as usize;
    let total = size.checked_add(8).ok_or("APK signing block size overflows")?;
    let start = central.checked_sub(total).ok_or("APK signing block is outside the file")?;
    let header = le_u64(bytes, start).ok_or("APK signing block is outside the file")?;
    if header != size_u64 {
        return Err("APK signing block sizes do not match".into());
    }
    let mut pairs = Vec::new();
    let mut retained = 0usize;
    let mut at = start + 8;
    let end = central - 24;
    while at + 12 <= end {
        obey_deadline()?;
        if pairs.len() >= MAX_BLOCK_PAIRS || retained >= MAX_CERTIFICATE_BYTES.saturating_mul(4) {
            return Err("APK signing block exceeds the pair budget".into());
        }
        let len_u64 = le_u64(bytes, at).ok_or("APK signing block pair is truncated")?;
        if len_u64 < 4 || len_u64 > end as u64 {
            return Err("APK signing block pair is truncated".into());
        }
        let len = len_u64 as usize;
        let value_end = at.checked_add(8).and_then(|base| base.checked_add(len)).ok_or("APK signing block pair is truncated")?;
        if value_end > end {
            return Err("APK signing block pair is truncated".into());
        }
        let id = le_u32(bytes, at + 8).ok_or("APK signing block pair is truncated")?;
        let value = bytes[at + 12..value_end].to_vec();
        retained = retained.saturating_add(value.len());
        pairs.push(BlockPair { id, value });
        at = value_end;
    }
    if at != end {
        return Err("APK signing block pairs do not consume the block".into());
    }
    Ok(Some(SigningBlock { start, central, eocd, pairs }))
}

fn signing_content_sha256(bytes: &[u8], block: &SigningBlock) -> Result<[u8; 32], String> {
    if block.start > block.central || block.central > block.eocd || block.eocd > bytes.len() {
        return Err("APK signing block ranges are inconsistent".into());
    }
    let mut eocd = bytes[block.eocd..].to_vec();
    if eocd.len() < 22 {
        return Err("ZIP end of central directory is truncated".into());
    }
    let adjusted = u32::try_from(block.start).map_err(|_| "signing block offset exceeds 32 bits".to_string())?;
    eocd[16..20].copy_from_slice(&adjusted.to_le_bytes());
    chunked_sha256(&[
        &bytes[..block.start],
        &bytes[block.central..block.eocd],
        &eocd,
    ])
}

fn chunked_sha256(regions: &[&[u8]]) -> Result<[u8; 32], String> {
    let mut digests = Vec::new();
    for region in regions {
        let mut at = 0;
        while at < region.len() {
            obey_deadline()?;
            let end = at.saturating_add(CONTENT_CHUNK).min(region.len());
            digests.push(sha256(&chunk_prefix(&region[at..end])));
            at = end;
        }
    }
    let mut top = Vec::new();
    top.push(0x5a);
    top.extend_from_slice(&(digests.len() as u32).to_le_bytes());
    for digest in &digests {
        top.extend_from_slice(digest);
    }
    Ok(sha256(&top))
}

fn chunk_prefix(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + 5);
    out.push(0xa5);
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(data);
    out
}

struct ParsedSigners { signers: Vec<Json>, digests: Vec<Json>, lineage: Vec<Json>, partial: bool }

fn parse_signers(scheme: &str, value: &[u8], content: Option<&[u8; 32]>) -> Result<ParsedSigners, String> {
    let mut envelope = Take { data: value, at: 0 };
    let sequence = envelope.prefixed().map_err(|error| format!("{scheme} signer sequence: {error}"))?;
    if envelope.rest() != 0 {
        return Err(format!("{scheme} signer sequence has trailing bytes"));
    }
    let mut cursor = Take { data: sequence, at: 0 };
    let mut signers = Vec::new();
    let mut digests = Vec::new();
    let mut lineage = Vec::new();
    let mut partial = false;
    let mut index = 0usize;
    while cursor.rest() > 0 {
        obey_deadline()?;
        if index >= MAX_SIGNATURE_ROWS {
            partial = true;
            break;
        }
        let signer = cursor.prefixed().map_err(|error| format!("{scheme} signer {index}: {error}"))?;
        match parse_one_signer(scheme, index, signer, content) {
            Ok(one) => {
                partial |= one.partial;
                signers.push(one.signer);
                digests.extend(one.digests);
                lineage.extend(one.lineage);
            }
            Err(error) => {
                partial = true;
                signers.push(signer_row(scheme, index, None, "", &error));
            }
        }
        index += 1;
    }
    if signers.is_empty() {
        return Err(format!("{scheme} signer sequence is empty"));
    }
    Ok(ParsedSigners { signers, digests, lineage, partial })
}

struct OneSigner { signer: Json, digests: Vec<Json>, lineage: Vec<Json>, partial: bool }

fn parse_one_signer(scheme: &str, index: usize, bytes: &[u8], content: Option<&[u8; 32]>) -> Result<OneSigner, String> {
    let mut cursor = Take { data: bytes, at: 0 };
    let signed = cursor.prefixed()?;
    let (outer_min_sdk, outer_max_sdk) = if scheme == "v3" || scheme == "v3.1" {
        (Some(cursor.u32()?), Some(cursor.u32()?))
    } else {
        (None, None)
    };
    let signatures = cursor.prefixed()?;
    let public_key = cursor.prefixed()?;
    let uninterpreted = cursor.rest();
    let signature_check = apk_signature_check(signed, signatures, public_key)?;
    let mut signed_cursor = Take { data: signed, at: 0 };
    let digest_bytes = signed_cursor.prefixed()?;
    let cert_bytes = signed_cursor.prefixed()?;
    let (min_sdk, max_sdk, attr_bytes) = if scheme == "v3" || scheme == "v3.1" {
        let min_sdk = signed_cursor.u32()?;
        let max_sdk = signed_cursor.u32()?;
        (Some(min_sdk), Some(max_sdk), signed_cursor.prefixed()?)
    } else {
        (None, None, signed_cursor.prefixed()?)
    };
    let (cert, cert_incomplete) = certificate_sequence(cert_bytes)?;
    let certificate_spki = cert.as_deref().and_then(certificate_subject_public_key_info);
    let certificate_key_binding = match certificate_spki {
        Some(spki) if spki == public_key => "matched",
        Some(_) => "mismatched",
        None => "not_performed",
    };
    let id = format!("{scheme}:{index}");
    let sdk_bounds_mismatch = outer_min_sdk != min_sdk || outer_max_sdk != max_sdk;
    let mut partial = cert_incomplete
        || sdk_bounds_mismatch
        || certificate_key_binding != "matched"
        || !matches!(signature_check.status, "verified" | "failed");
    let signature_verification = match certificate_key_binding {
        "mismatched" => "failed",
        "not_performed" => "not_performed",
        _ => signature_check.status,
    };
    let signature_verified = match certificate_key_binding {
        "mismatched" => Some(false),
        "not_performed" => None,
        _ => signature_check.verified,
    };
    let cert_reason = if cert_incomplete {
        "certificate sequence is missing or truncated"
    } else if sdk_bounds_mismatch {
        "signer SDK bounds differ from signed data"
    } else {
        ""
    };
    let mut digests = Vec::new();
    let mut digest_cursor = Take { data: digest_bytes, at: 0 };
    let mut digest_index = 0usize;
    while digest_cursor.rest() > 0 {
        obey_deadline()?;
        if digest_index >= MAX_DIGEST_ROWS {
            partial = true;
            break;
        }
        let record = match digest_cursor.prefixed() {
            Ok(record) => record,
            Err(_) => {
                partial = true;
                break;
            }
        };
        let mut record_cursor = Take { data: record, at: 0 };
        let algorithm = match record_cursor.u32() {
            Ok(value) => value,
            Err(_) => {
                partial = true;
                break;
            }
        };
        let raw = match record_cursor.u32() {
            Ok(len) => match record_cursor.bytes(len as usize) {
                Ok(bytes) => bytes,
                Err(_) => {
                    partial = true;
                    break;
                }
            },
            Err(_) => {
                partial = true;
                break;
            }
        };
        let matches = if raw.len() == 32 && content.is_some() && digest_kind(algorithm) == Some("sha256") {
            Json::Bool(raw == content.unwrap())
        } else {
            Json::Null
        };
        digests.push(obj(&[
            ("id", s(format!("{id}:{digest_index}"))),
            ("scheme", s(scheme)),
            ("index", n(digest_index)),
            ("signer_id", s(&id)),
            ("signer_index", n(index)),
            ("signature_algorithm_id", n(algorithm)),
            ("algorithm", s(algorithm_name(algorithm))),
            ("declared_digest_hex", s(hex(raw))),
            ("matches_apk", matches),
            ("uninterpreted_bytes", n(record_cursor.rest())),
        ]));
        digest_index += 1;
    }
    let mut lineage = Vec::new();
    let (signature_list, signatures_truncated) = signature_rows(signatures)?;
    partial |= signatures_truncated;
    let mut attr_cursor = Take { data: attr_bytes, at: 0 };
    let mut attr_count = 0usize;
    while attr_cursor.rest() > 0 {
        obey_deadline()?;
        if attr_count >= MAX_LINEAGE_NODES {
            partial = true;
            break;
        }
        attr_count += 1;
        let record = match attr_cursor.prefixed() {
            Ok(record) => record,
            Err(_) => { partial = true; break; }
        };
        if record.len() < 4 {
            partial = true;
            continue;
        }
        let attr_id = u32::from_le_bytes(record[0..4].try_into().unwrap());
        if attr_id == 0x3ba0_6f8c {
            match parse_lineage(scheme, &id, index, &record[4..]) {
                Ok((nodes, truncated)) => {
                    partial |= truncated;
                    lineage.extend(nodes);
                }
                Err(_) => partial = true,
            }
        }
    }
    let signer = obj(&[
        ("id", s(&id)),
        ("scheme", s(scheme)),
        ("index", n(index)),
        ("certificate", cert.as_ref().map(|bytes| s(hex(bytes))).unwrap_or(Json::Null)),
        ("certificate_sha256", cert.as_ref().map(|bytes| s(hex(&sha256(bytes)))).unwrap_or(Json::Null)),
        ("certificate_key_binding", s(certificate_key_binding)),
        ("certificate_spki_sha256", certificate_spki.map(|spki| s(hex(&sha256(spki)))).unwrap_or(Json::Null)),
        ("embedded_public_key_sha256", s(hex(&sha256(public_key)))),
        ("signatures", Json::Arr(signature_list)),
        ("cryptographic_signature_verification", s(signature_check.status)),
        ("signature_verification", s(signature_verification)),
        ("signature_verified", signature_verified.map(Json::Bool).unwrap_or(Json::Null)),
        ("verified_signature_algorithm_id", signature_check.algorithm.map(n).unwrap_or(Json::Null)),
        ("public_key_bytes", n(public_key.len())),
        ("uninterpreted_signed_data_bytes", n(signed_cursor.rest())),
        ("uninterpreted_signer_bytes", n(uninterpreted)),
        ("min_sdk", min_sdk.map(n).unwrap_or(Json::Null)),
        ("max_sdk", max_sdk.map(n).unwrap_or(Json::Null)),
        ("signature_file", Json::Null),
        ("block_file", Json::Null),
        ("signer_infos", Json::Arr(Vec::new())),
        ("decode_error", if cert_reason.is_empty() { Json::Null } else { s(cert_reason) }),
    ]);
    Ok(OneSigner { signer, digests, lineage, partial })
}

struct ApkSignatureCheck {
    status: &'static str,
    verified: Option<bool>,
    algorithm: Option<u32>,
}

fn apk_signature_check(signed: &[u8], signatures: &[u8], public_key: &[u8]) -> Result<ApkSignatureCheck, String> {
    let mut cursor = Take { data: signatures, at: 0 };
    let mut selected: Option<&[u8]> = None;
    while cursor.rest() > 0 {
        obey_deadline()?;
        let Ok(record) = cursor.prefixed() else {
            return Ok(ApkSignatureCheck { status: "not_performed", verified: None, algorithm: None });
        };
        let mut item = Take { data: record, at: 0 };
        let Ok(algorithm) = item.u32() else {
            return Ok(ApkSignatureCheck { status: "not_performed", verified: None, algorithm: None });
        };
        let Ok(signature) = item.prefixed() else {
            return Ok(ApkSignatureCheck { status: "not_performed", verified: None, algorithm: None });
        };
        if item.rest() != 0 {
            return Ok(ApkSignatureCheck { status: "not_performed", verified: None, algorithm: None });
        }
        // This implementation supports RSA PKCS#1 v1.5 with SHA-256 (0x0103).
        // It chooses the strongest supported entry; other algorithms remain unsupported.
        if algorithm == 0x0103 {
            if selected.is_some() {
                return Ok(ApkSignatureCheck { status: "not_performed", verified: None, algorithm: Some(algorithm) });
            }
            selected = Some(signature);
        }
    }
    let Some(signature) = selected else {
        return Ok(ApkSignatureCheck { status: "unsupported", verified: None, algorithm: None });
    };
    let Some((modulus, exponent)) = rsa_public_key_components(public_key) else {
        return Ok(ApkSignatureCheck { status: "unsupported", verified: None, algorithm: Some(0x0103) });
    };
    let Some(verified) = rsa_pkcs1_sha256_verify(&modulus, &exponent, signature, signed) else {
        return Ok(ApkSignatureCheck { status: "unsupported", verified: None, algorithm: Some(0x0103) });
    };
    Ok(ApkSignatureCheck {
        status: if verified { "verified" } else { "failed" },
        verified: Some(verified),
        algorithm: Some(0x0103),
    })
}

fn rsa_public_key_components(spki: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let (tag, sequence, end) = der_item(spki, 0)?;
    if tag != 0x30 || end != spki.len() {
        return None;
    }
    let (tag, algorithm, mut at) = der_item(sequence, 0)?;
    if tag != 0x30 {
        return None;
    }
    let (tag, oid, oid_end) = der_item(algorithm, 0)?;
    if tag != 0x06 || oid != [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01] {
        return None;
    }
    if oid_end < algorithm.len() {
        let (tag, parameters, parameters_end) = der_item(algorithm, oid_end)?;
        if tag != 0x05 || !parameters.is_empty() || parameters_end != algorithm.len() {
            return None;
        }
    }
    let (tag, bit_string, bit_string_end) = der_item(sequence, at)?;
    if tag != 0x03 || bit_string_end != sequence.len() || bit_string.first() != Some(&0) {
        return None;
    }
    at = 1;
    let encoded_key = bit_string.get(at..)?;
    let (tag, rsa_key, rsa_end) = der_item(encoded_key, 0)?;
    if tag != 0x30 || rsa_end != encoded_key.len() {
        return None;
    }
    let (tag, modulus, next) = der_item(rsa_key, 0)?;
    if tag != 0x02 {
        return None;
    }
    let (tag, exponent, final_end) = der_item(rsa_key, next)?;
    if tag != 0x02 || final_end != rsa_key.len() {
        return None;
    }
    Some((der_unsigned_integer(modulus)?, der_unsigned_integer(exponent)?))
}

fn der_item(bytes: &[u8], at: usize) -> Option<(u8, &[u8], usize)> {
    let tag = *bytes.get(at)?;
    let (len, body_at) = der_len(bytes, at.checked_add(1)?)?;
    let end = body_at.checked_add(len)?;
    if end > bytes.len() {
        return None;
    }
    Some((tag, &bytes[body_at..end], end))
}

fn certificate_subject_public_key_info(certificate: &[u8]) -> Option<&[u8]> {
    let (tag, certificate_body, certificate_end) = der_item(certificate, 0)?;
    if tag != 0x30 || certificate_end != certificate.len() {
        return None;
    }
    let (tag, tbs_certificate, tbs_end) = der_item(certificate_body, 0)?;
    if tag != 0x30 {
        return None;
    }
    let (tag, _, algorithm_end) = der_item(certificate_body, tbs_end)?;
    if tag != 0x30 {
        return None;
    }
    let (tag, signature, signature_end) = der_item(certificate_body, algorithm_end)?;
    if tag != 0x03 || signature.first() != Some(&0) || signature_end != certificate_body.len() {
        return None;
    }

    let mut at = 0usize;
    if tbs_certificate.first() == Some(&0xa0) {
        let (_, _, end) = der_item(tbs_certificate, at)?;
        at = end;
    }
    for expected_tag in [0x02, 0x30, 0x30, 0x30, 0x30] {
        let (tag, _, end) = der_item(tbs_certificate, at)?;
        if tag != expected_tag {
            return None;
        }
        at = end;
    }

    let start = at;
    let (tag, _, end) = der_item(tbs_certificate, start)?;
    if tag != 0x30 {
        return None;
    }
    Some(&tbs_certificate[start..end])
}

fn der_unsigned_integer(bytes: &[u8]) -> Option<Vec<u8>> {
    if bytes.is_empty() || bytes[0] & 0x80 != 0 {
        return None;
    }
    let body = if bytes.len() > 1 && bytes[0] == 0 {
        if bytes[1] & 0x80 == 0 {
            return None;
        }
        &bytes[1..]
    } else {
        bytes
    };
    if body.is_empty() || body.iter().all(|byte| *byte == 0) {
        return None;
    }
    Some(body.to_vec())
}

fn rsa_pkcs1_sha256_verify(modulus: &[u8], exponent: &[u8], signature: &[u8], message: &[u8]) -> Option<bool> {
    let modulus = canonical_unsigned_be(modulus);
    let exponent = canonical_unsigned_be(exponent);
    if modulus.len() < 62 || modulus.len() > 512 || exponent.is_empty() || exponent.len() > 8 {
        return None;
    }
    if exponent.last().copied().unwrap_or(0) & 1 == 0 || (exponent.len() == 1 && exponent[0] < 3) {
        return None;
    }
    if signature.len() != modulus.len() {
        return Some(false);
    }
    let n = SignatureNat::from_be(modulus);
    let e = SignatureNat::from_be(exponent);
    let sig = SignatureNat::from_be(signature);
    if n.is_zero() || e.is_zero() || n.bit_len() < 1024 || n.bit_len() > 4096 || !n.bit(0) || e.cmp(&n) != std::cmp::Ordering::Less {
        return None;
    }
    if sig.cmp(&n) != std::cmp::Ordering::Less {
        return Some(false);
    }
    let encoded = sig.modexp(&e, &n).to_be(modulus.len());
    let digest_info_prefix = [0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20];
    Some(pkcs1_sha256_encoded_matches(&encoded, &digest_info_prefix, &sha256(message)))
}

fn canonical_unsigned_be(bytes: &[u8]) -> &[u8] {
    let start = bytes.iter().position(|byte| *byte != 0).unwrap_or(bytes.len());
    &bytes[start..]
}

fn pkcs1_sha256_encoded_matches(encoded: &[u8], prefix: &[u8], hash: &[u8]) -> bool {
    let tail = prefix.len().saturating_add(hash.len());
    if encoded.len() < tail.saturating_add(11) || encoded.first() != Some(&0) || encoded.get(1) != Some(&1) {
        return false;
    }
    let separator = encoded.len() - tail - 1;
    if separator < 10 || encoded[separator] != 0 {
        return false;
    }
    if encoded[2..separator].iter().any(|byte| *byte != 0xff) {
        return false;
    }
    let digest_info = &encoded[separator + 1..];
    digest_info.len() == tail && &digest_info[..prefix.len()] == prefix && &digest_info[prefix.len()..] == hash
}

// This mirrors the repository's in-tree RSA modular arithmetic in codesign.rs,
// kept local because that helper is private to its sibling module.
#[derive(Clone)]
struct SignatureNat {
    limb: Vec<u32>,
}

impl SignatureNat {
    fn from_be(bytes: &[u8]) -> Self {
        let mut limb = Vec::new();
        let mut acc = 0u32;
        let mut shift = 0u32;
        for &byte in bytes.iter().rev() {
            acc |= (byte as u32) << shift;
            shift += 8;
            if shift == 32 {
                limb.push(acc);
                acc = 0;
                shift = 0;
            }
        }
        if shift != 0 {
            limb.push(acc);
        }
        if limb.is_empty() {
            limb.push(0);
        }
        Self { limb }.normalized()
    }

    fn is_zero(&self) -> bool {
        self.limb.iter().all(|limb| *limb == 0)
    }

    fn normalized(mut self) -> Self {
        while self.limb.len() > 1 && self.limb.last() == Some(&0) {
            self.limb.pop();
        }
        if self.limb.is_empty() {
            self.limb.push(0);
        }
        self
    }

    fn to_be(&self, width: usize) -> Vec<u8> {
        let mut out = vec![0u8; width];
        for (index, limb) in self.limb.iter().enumerate() {
            for byte in 0..4 {
                let at = index * 4 + byte;
                if at < width {
                    out[width - 1 - at] = (*limb >> (8 * byte)) as u8;
                }
            }
        }
        out
    }

    fn significant(&self) -> usize {
        self.limb.iter().rposition(|limb| *limb != 0).map(|index| index + 1).unwrap_or(0)
    }

    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        let left = self.significant();
        let right = other.significant();
        if left != right {
            return left.cmp(&right);
        }
        for index in (0..left).rev() {
            if self.limb[index] != other.limb[index] {
                return self.limb[index].cmp(&other.limb[index]);
            }
        }
        std::cmp::Ordering::Equal
    }

    fn bit_len(&self) -> usize {
        let significant = self.significant();
        if significant == 0 {
            return 0;
        }
        let top = self.limb[significant - 1];
        (significant - 1) * 32 + (32 - top.leading_zeros() as usize)
    }

    fn bit(&self, index: usize) -> bool {
        let limb = index / 32;
        let offset = index % 32;
        self.limb.get(limb).map(|value| value & (1u32 << offset) != 0).unwrap_or(false)
    }

    fn add(&self, other: &Self) -> Self {
        let count = self.limb.len().max(other.limb.len());
        let mut limb = Vec::with_capacity(count + 1);
        let mut carry = 0u64;
        for index in 0..count {
            let left = self.limb.get(index).copied().unwrap_or(0) as u64;
            let right = other.limb.get(index).copied().unwrap_or(0) as u64;
            let current = left + right + carry;
            limb.push(current as u32);
            carry = current >> 32;
        }
        if carry != 0 {
            limb.push(carry as u32);
        }
        Self { limb }.normalized()
    }

    fn add_u32(&self, value: u32) -> Self {
        self.add(&Self { limb: vec![value] })
    }

    fn sub(&self, other: &Self) -> Self {
        let mut limb = self.limb.clone();
        let mut borrow = 0i64;
        for index in 0..limb.len() {
            let right = other.limb.get(index).copied().unwrap_or(0) as i64;
            let current = limb[index] as i64 - right - borrow;
            if current < 0 {
                limb[index] = (current + (1i64 << 32)) as u32;
                borrow = 1;
            } else {
                limb[index] = current as u32;
                borrow = 0;
            }
        }
        Self { limb }.normalized()
    }

    fn mul(&self, other: &Self) -> Self {
        if self.is_zero() || other.is_zero() {
            return Self { limb: vec![0] };
        }
        let mut limb = vec![0u32; self.limb.len() + other.limb.len() + 1];
        for i in 0..self.limb.len() {
            let mut carry = 0u64;
            for j in 0..other.limb.len() {
                let current = limb[i + j] as u64 + (self.limb[i] as u64) * (other.limb[j] as u64) + carry;
                limb[i + j] = current as u32;
                carry = current >> 32;
            }
            let mut k = i + other.limb.len();
            while carry != 0 {
                let current = limb[k] as u64 + carry;
                limb[k] = current as u32;
                carry = current >> 32;
                k += 1;
            }
        }
        Self { limb }.normalized()
    }

    fn shl1(&self) -> Self {
        if self.is_zero() {
            return Self { limb: vec![0] };
        }
        let mut limb = Vec::with_capacity(self.limb.len() + 1);
        let mut carry = 0u32;
        for value in &self.limb {
            limb.push((value << 1) | carry);
            carry = value >> 31;
        }
        if carry != 0 {
            limb.push(carry);
        }
        Self { limb }.normalized()
    }

    fn modulo(&self, modulus: &Self) -> Self {
        if modulus.is_zero() || self.cmp(modulus) == std::cmp::Ordering::Less {
            return self.clone().normalized();
        }
        let mut remainder = Self { limb: vec![0] };
        for index in (0..self.bit_len()).rev() {
            remainder = remainder.shl1();
            if self.bit(index) {
                remainder = remainder.add_u32(1);
            }
            if remainder.cmp(modulus) != std::cmp::Ordering::Less {
                remainder = remainder.sub(modulus);
            }
        }
        remainder.normalized()
    }

    fn modexp(&self, exponent: &Self, modulus: &Self) -> Self {
        if modulus.is_zero() {
            return Self { limb: vec![0] };
        }
        let mut result = Self { limb: vec![1] };
        let base = self.modulo(modulus);
        for index in (0..exponent.bit_len()).rev() {
            result = result.mul(&result).modulo(modulus);
            if exponent.bit(index) {
                result = result.mul(&base).modulo(modulus);
            }
        }
        result
    }
}

const V4_SIDECAR_BUDGET: u64 = 16 * 1024 * 1024;

fn v4_over_budget(sidecar: &str, partial: &mut bool, notes: &mut Vec<String>) -> Json {
    *partial = true;
    let reason = "v4 sidecar exceeds the read budget.";
    notes.push(reason.into());
    obj(&[
        ("inspected", Json::Bool(false)),
        ("sidecar", s("partial")),
        ("path", s(sidecar)),
        ("version", Json::Null),
        ("reason", s(reason)),
    ])
}

fn read_v4_sidecar(apk_path: &str, explicit: Option<&str>, content: Option<&[u8; 32]>, signers: &mut Vec<Json>, digests: &mut Vec<Json>, partial: &mut bool, notes: &mut Vec<String>) -> Result<Json, String> {
    let sidecar = if let Some(path) = explicit {
        if path.is_empty() {
            return Err("idsig_path is empty".into());
        }
        Some(path.to_string())
    } else {
        let sibling = format!("{apk_path}.idsig");
        if Path::new(&sibling).is_file() { Some(sibling) } else { None }
    };
    let Some(sidecar) = sidecar else {
        let reason = "APK Signature Scheme v4 uses a separate sidecar and was outside this inspection.";
        notes.push(reason.into());
        return Ok(obj(&[
            ("inspected", Json::Bool(false)),
            ("sidecar", s("outside-inspection")),
            ("path", Json::Null),
            ("version", Json::Null),
            ("reason", s(reason)),
        ]));
    };
    let file_path = Path::new(&sidecar);
    if !file_path.is_file() {
        return Err(format!("v4 sidecar is not a file: {sidecar}"));
    }
    let mut file = File::open(file_path).map_err(|error| format!("Failed to open {sidecar}: {error}"))?;
    let length = file.metadata().map_err(|error| format!("Failed to read {sidecar}: {error}"))?.len();
    if length > V4_SIDECAR_BUDGET {
        return Ok(v4_over_budget(&sidecar, partial, notes));
    }
    let bytes = match read_capped(&mut file, V4_SIDECAR_BUDGET, &sidecar)? {
        CappedRead::Bytes(bytes) => bytes,
        CappedRead::Exceeded => return Ok(v4_over_budget(&sidecar, partial, notes)),
    };
    match parse_v4(&bytes, content, signers, digests) {
        Ok(version) => {
            notes.push("v4 signature bytes were read and were not verified.".into());
            Ok(obj(&[
                ("inspected", Json::Bool(true)),
                ("sidecar", s("read")),
                ("path", s(&sidecar)),
                ("version", n(version)),
                ("reason", Json::Null),
            ]))
        }
        Err(error) => {
            *partial = true;
            notes.push(format!("v4 sidecar: {error}"));
            Ok(obj(&[
                ("inspected", Json::Bool(true)),
                ("sidecar", s("partial")),
                ("path", s(&sidecar)),
                ("version", Json::Null),
                ("reason", s(&error)),
            ]))
        }
    }
}

fn parse_v4(bytes: &[u8], content: Option<&[u8; 32]>, signers: &mut Vec<Json>, digests: &mut Vec<Json>) -> Result<u32, String> {
    if bytes.len() < 12 {
        return Err("v4 sidecar is truncated".into());
    }
    let version = u32::from_le_bytes(bytes[0..4].try_into().unwrap());
    if version != 2 {
        return Err(format!("v4 sidecar version {version} is not 2"));
    }
    let mut cursor = Take { data: bytes, at: 4 };
    let hashing = cursor.prefixed().map_err(|_| "v4 hashing info is truncated".to_string())?;
    let signing = cursor.prefixed().map_err(|_| "v4 signing info is truncated".to_string())?;
    parse_v4_hashing(hashing)?;
    let mut signing_cursor = Take { data: signing, at: 0 };
    if signing_cursor.rest() == 0 {
        return Err("v4 signing info is empty".into());
    }
    parse_one_v4_signer(&mut signing_cursor, 0, content, signers, digests)?;
    let mut index = 1usize;
    while signing_cursor.rest() > 0 {
        obey_deadline()?;
        if index >= MAX_SIGNATURE_ROWS {
            return Err("v4 signer output stopped at the row budget".into());
        }
        let _block_id = signing_cursor.u32().map_err(|_| "v4 signing info block is truncated".to_string())?;
        let block = signing_cursor.prefixed().map_err(|_| "v4 signing info block is truncated".to_string())?;
        let mut block_cursor = Take { data: block, at: 0 };
        parse_one_v4_signer(&mut block_cursor, index, content, signers, digests)?;
        if block_cursor.rest() != 0 {
            return Err("v4 signing info block has trailing bytes".into());
        }
        index += 1;
    }
    if cursor.rest() > 0 {
        let _tree = cursor.prefixed().map_err(|_| "v4 merkle tree is truncated".to_string())?;
        if cursor.rest() != 0 {
            return Err("v4 merkle tree does not consume the sidecar".into());
        }
    }
    Ok(version)
}

fn parse_v4_hashing(bytes: &[u8]) -> Result<(), String> {
    let mut cursor = Take { data: bytes, at: 0 };
    let algorithm = cursor.u32().map_err(|_| "v4 hashing info is truncated".to_string())?;
    if cursor.rest() < 1 {
        return Err("v4 hashing info is truncated".into());
    }
    let log2 = {
        let log2_bytes = cursor.bytes(1)?;
        log2_bytes[0]
    };
    if log2 != 12 {
        return Err(format!("v4 block size {log2} is not 12"));
    }
    let salt = cursor.prefixed().map_err(|_| "v4 hashing salt is truncated".to_string())?;
    if salt.len() > 32 {
        return Err("v4 salt exceeds 32 bytes".into());
    }
    let root = cursor.prefixed().map_err(|_| "v4 root hash is truncated".to_string())?;
    if root.is_empty() {
        return Err("v4 root hash is empty".into());
    }
    if cursor.rest() != 0 {
        return Err("v4 hashing info has trailing bytes".into());
    }
    if algorithm != 1 {
        return Err(format!("v4 hash algorithm {algorithm} is not the supported digest"));
    }
    if root.len() != 32 {
        return Err("v4 root hash length is not 32".into());
    }
    Ok(())
}

fn parse_one_v4_signer(cursor: &mut Take, index: usize, content: Option<&[u8; 32]>, signers: &mut Vec<Json>, digests: &mut Vec<Json>) -> Result<(), String> {
    if signers.len() >= MAX_SIGNATURE_ROWS || digests.len() >= MAX_DIGEST_ROWS {
        return Err("v4 signer output stopped at the row budget".into());
    }
    let apk_digest = cursor.prefixed().map_err(|_| "v4 apk digest is truncated".to_string())?.to_vec();
    let certificate = cursor.prefixed().map_err(|_| "v4 certificate is truncated".to_string())?.to_vec();
    if certificate.is_empty() {
        return Err("v4 certificate is missing".into());
    }
    let _additional = cursor.prefixed().map_err(|_| "v4 additional data is truncated".to_string())?;
    let _public_key = cursor.prefixed().map_err(|_| "v4 public key is truncated".to_string())?;
    let algorithm = cursor.u32().map_err(|_| "v4 signature algorithm is truncated".to_string())?;
    let signature = cursor.prefixed().map_err(|_| "v4 signature is truncated".to_string())?;
    signers.push(signer_row("v4", index, Some(certificate.as_slice()), "", ""));
    let matches = if apk_digest.len() == 32 && content.is_some() && digest_kind(algorithm) == Some("sha256") {
        Json::Bool(apk_digest.as_slice() == content.unwrap())
    } else {
        Json::Null
    };
    digests.push(obj(&[
        ("id", s(format!("v4:{index}:0"))),
        ("scheme", s("v4")),
        ("index", n(0)),
        ("signer_id", s(format!("v4:{index}"))),
        ("signer_index", n(index)),
        ("signature_algorithm_id", n(algorithm)),
        ("algorithm", s(algorithm_name(algorithm))),
        ("declared_digest_hex", s(hex(&apk_digest))),
        ("matches_apk", matches),
        ("uninterpreted_bytes", n(signature.len())),
    ]));
    Ok(())
}

fn signer_row(scheme: &str, index: usize, cert: Option<&[u8]>, file: &str, error: &str) -> Json {
    obj(&[
        ("id", s(format!("{scheme}:{index}"))),
        ("scheme", s(scheme)),
        ("index", n(index)),
        ("certificate", cert.map(hex).map(s).unwrap_or(Json::Null)),
        ("certificate_sha256", cert.map(|bytes| hex(&sha256(bytes))).map(s).unwrap_or(Json::Null)),
        ("signatures", Json::Arr(Vec::new())),
        ("signature_verification", s("not_performed")),
        ("signature_verified", Json::Null),
        ("verified_signature_algorithm_id", Json::Null),
        ("public_key_bytes", n(0)),
        ("uninterpreted_signed_data_bytes", n(0)),
        ("uninterpreted_signer_bytes", n(0)),
        ("min_sdk", Json::Null),
        ("max_sdk", Json::Null),
        ("signature_file", if file.is_empty() { Json::Null } else { s(file) }),
        ("block_file", Json::Null),
        ("signer_infos", Json::Arr(Vec::new())),
        ("decode_error", if error.is_empty() { Json::Null } else { s(error) }),
    ])
}

fn signature_rows(bytes: &[u8]) -> Result<(Vec<Json>, bool), String> {
    let mut cursor = Take { data: bytes, at: 0 };
    let mut rows = Vec::new();
    let mut truncated = false;
    while cursor.rest() > 0 {
        obey_deadline()?;
        if rows.len() >= MAX_DIGEST_ROWS {
            truncated = true;
            break;
        }
        let record = match cursor.prefixed() {
            Ok(record) => record,
            Err(_) => {
                truncated = true;
                break;
            }
        };
        let mut inner = Take { data: record, at: 0 };
        let algorithm = match inner.u32() {
            Ok(value) => value,
            Err(_) => {
                truncated = true;
                break;
            }
        };
        let signature = match inner.prefixed() {
            Ok(bytes) => bytes,
            Err(_) => {
                truncated = true;
                break;
            }
        };
        if inner.rest() != 0 {
            truncated = true;
        }
        rows.push(obj(&[
            ("signature_algorithm_id", n(algorithm)),
            ("algorithm", s(algorithm_name(algorithm))),
            ("bytes", n(signature.len())),
        ]));
    }
    Ok((rows, truncated))
}

fn parse_lineage(scheme: &str, signer_id: &str, signer_index: usize, value: &[u8]) -> Result<(Vec<Json>, bool), String> {
    let mut cursor = Take { data: value, at: 0 };
    if cursor.rest() >= 4 && cursor.u32()? == 1 && cursor.rest() > 0 {
        // A leading version word is not a node.
    } else {
        cursor.at = 0;
    }
    let mut nodes = Vec::new();
    let mut previous = None;
    let mut index = 0usize;
    let mut truncated = false;
    while cursor.rest() > 0 {
        obey_deadline()?;
        if nodes.len() >= MAX_LINEAGE_NODES {
            truncated = true;
            break;
        }
        let node = cursor.prefixed()?;
        let mut node_cursor = Take { data: node, at: 0 };
        let signed = node_cursor.prefixed()?;
        let flags = node_cursor.u32()?;
        let cert = first_length_prefixed(signed);
        let id = format!("{signer_id}:lineage:{index}");
        nodes.push(obj(&[
            ("id", s(&id)),
            ("scheme", s(scheme)),
            ("index", n(index)),
            ("signer_id", s(signer_id)),
            ("signer_index", n(signer_index)),
            ("previous_id", previous.clone().map(s).unwrap_or(Json::Null)),
            ("certificate", cert.as_ref().map(|bytes| s(hex(bytes))).unwrap_or(Json::Null)),
            ("certificate_sha256", cert.as_ref().map(|bytes| s(hex(&sha256(bytes)))).unwrap_or(Json::Null)),
            ("flags", n(flags)),
            ("capabilities", Json::Null),
        ]));
        previous = Some(id);
        index += 1;
    }
    Ok((nodes, truncated))
}

fn certificate_sequence(bytes: &[u8]) -> Result<(Option<Vec<u8>>, bool), String> {
    if bytes.is_empty() {
        return Ok((None, true));
    }
    let mut cursor = Take { data: bytes, at: 0 };
    let mut first = None;
    let mut count = 0usize;
    let mut partial = false;
    while cursor.rest() > 0 {
        obey_deadline()?;
        if count >= MAX_CERTIFICATES {
            partial = true;
            break;
        }
        let record = match cursor.prefixed() {
            Ok(record) => record,
            Err(_) => {
                partial = true;
                break;
            }
        };
        count += 1;
        if record.is_empty() {
            partial = true;
            continue;
        }
        if first.is_none() {
            first = Some(record.to_vec());
        }
    }
    if first.is_none() {
        partial = true;
    }
    Ok((first, partial))
}

fn first_length_prefixed(bytes: &[u8]) -> Option<Vec<u8>> {
    let mut cursor = Take { data: bytes, at: 0 };
    cursor.prefixed().ok().map(|item| item.to_vec())
}

fn digest_kind(algorithm: u32) -> Option<&'static str> {
    match algorithm {
        0x0101 | 0x0103 | 0x0201 | 0x0301 => Some("sha256"),
        0x0102 | 0x0104 | 0x0202 | 0x0203 | 0x0302 => Some("sha512"),
        _ => None,
    }
}

fn algorithm_name(algorithm: u32) -> String {
    match algorithm {
        0x0101 => "rsa-pss-sha256".into(),
        0x0102 => "rsa-pss-sha512".into(),
        0x0103 => "rsa-pkcs1-sha256".into(),
        0x0104 => "rsa-pkcs1-sha512".into(),
        0x0201 => "ecdsa-sha256".into(),
        0x0202 => "ecdsa-sha512".into(),
        0x0301 => "dsa-sha256".into(),
        other => format!("algorithm-{other}"),
    }
}

struct Take<'a> { data: &'a [u8], at: usize }
impl<'a> Take<'a> {
    fn rest(&self) -> usize { self.data.len().saturating_sub(self.at) }
    fn u32(&mut self) -> Result<u32, String> {
        let bytes = self.bytes(4)?;
        Ok(u32::from_le_bytes(bytes.try_into().unwrap()))
    }
    fn bytes(&mut self, len: usize) -> Result<&'a [u8], String> {
        if self.rest() < len {
            return Err("length-prefixed field is truncated".into());
        }
        let out = &self.data[self.at..self.at + len];
        self.at += len;
        Ok(out)
    }
    fn prefixed(&mut self) -> Result<&'a [u8], String> {
        let len = self.u32()? as usize;
        self.bytes(len)
    }
}

fn der_certificates(bytes: &[u8]) -> Result<(Vec<Vec<u8>>, bool), String> {
    let mut found = Vec::new();
    let mut retained = 0usize;
    let mut truncated = false;
    let mut at = 0usize;
    while at + 2 < bytes.len() {
        if at % 4096 == 0 {
            obey_deadline()?;
        }
        if found.len() >= MAX_CERTIFICATES || retained >= MAX_CERTIFICATE_BYTES {
            truncated = true;
            break;
        }
        if bytes[at] == 0x30 {
            if let Some((body, next)) = der_value(bytes, at) {
                if body.first() == Some(&0x30) {
                    let len = next.saturating_sub(at);
                    if found.len() >= MAX_CERTIFICATES || retained.saturating_add(len) > MAX_CERTIFICATE_BYTES {
                        truncated = true;
                        break;
                    }
                    found.push(bytes[at..next].to_vec());
                    retained += len;
                }
                at = next.max(at + 1);
                continue;
            }
        }
        at += 1;
    }
    Ok((found, truncated))
}

fn der_value(bytes: &[u8], at: usize) -> Option<(&[u8], usize)> {
    if at >= bytes.len() || bytes[at] & 0x1f == 0x1f {
        return None;
    }
    let mut cursor = at + 1;
    if cursor >= bytes.len() {
        return None;
    }
    let (len, next) = der_len(bytes, cursor)?;
    cursor = next;
    let end = cursor.checked_add(len)?;
    if end > bytes.len() {
        return None;
    }
    Some((&bytes[cursor..end], end))
}

fn der_len(bytes: &[u8], at: usize) -> Option<(usize, usize)> {
    let first = *bytes.get(at)?;
    if first < 0x80 {
        return Some((first as usize, at + 1));
    }
    let count = (first & 0x7f) as usize;
    if count == 0 || count > 3 {
        return None;
    }
    let start = at.checked_add(1)?;
    let end = start.checked_add(count)?;
    if end > bytes.len() {
        return None;
    }
    let mut len = 0usize;
    for byte in &bytes[start..end] {
        len = (len << 8) | *byte as usize;
    }
    Some((len, end))
}

fn zip_names(bytes: &[u8], deadline: std::time::Instant) -> Result<Vec<String>, String> {
    let eocd = find_eocd(bytes)?;
    let entries = u16_zip(bytes, eocd + 10)? as usize;
    let directory_size = u32_zip(bytes, eocd + 12)? as usize;
    let directory_at = u32_zip(bytes, eocd + 16)? as usize;
    let directory_end = directory_at.checked_add(directory_size).ok_or("ZIP central directory overflows")?;
    if directory_end > bytes.len() {
        return Err("ZIP central directory is outside the file".into());
    }
    let mut at = directory_at;
    let mut names = Vec::new();
    for _ in 0..entries {
        check_deadline(deadline)?;
        obey_deadline()?;
        if at.checked_add(46).map(|end| end > directory_end).unwrap_or(true) || bytes.get(at..at + 4) != Some(b"PK\x01\x02") {
            return Err("ZIP central directory entry is truncated or has a bad signature".into());
        }
        let name_len = u16_zip(bytes, at + 28)? as usize;
        let extra_len = u16_zip(bytes, at + 30)? as usize;
        let comment_len = u16_zip(bytes, at + 32)? as usize;
        let name_at = at.checked_add(46).ok_or("ZIP entry name is truncated")?;
        let name_end = name_at.checked_add(name_len).ok_or("ZIP entry name is truncated")?;
        let name = bytes.get(name_at..name_end).ok_or("ZIP entry name is truncated")?;
        names.push(String::from_utf8(name.to_vec()).map_err(|_| "ZIP entry name is not UTF-8".to_string())?);
        at = name_end.checked_add(extra_len).and_then(|value| value.checked_add(comment_len)).ok_or("ZIP central directory entry overflows")?;
        if at > directory_end {
            return Err("ZIP central directory entry is truncated or has a bad signature".into());
        }
        if names.len() > 100_000 {
            return Err("ZIP entry count exceeds 100000".into());
        }
    }
    Ok(names)
}

fn resource_pool(bytes: &[u8]) -> Result<(Option<Vec<String>>, Option<String>), String> {
    if bytes.len() < 12 {
        return Ok((None, None));
    }
    let Some(header_bytes) = bytes.get(2..4) else { return Ok((None, None)) };
    let Ok(header_arr) = header_bytes.try_into() else { return Ok((None, None)) };
    let header = u16::from_le_bytes(header_arr) as usize;
    let Some(size_bytes) = bytes.get(4..8) else { return Ok((None, None)) };
    let Ok(size_arr) = size_bytes.try_into() else { return Ok((None, None)) };
    let size = u32::from_le_bytes(size_arr) as usize;
    if header >= bytes.len() || size > bytes.len() {
        return Ok((None, None));
    }
    let mut at = header;
    while at.checked_add(8).is_some_and(|end| end <= size) {
        obey_deadline()?;
        let Ok(kind_arr) = bytes[at..at + 2].try_into() else { return Ok((None, None)) };
        let chunk = u16::from_le_bytes(kind_arr);
        let Ok(chunk_arr) = bytes[at + 4..at + 8].try_into() else { return Ok((None, None)) };
        let chunk_size = u32::from_le_bytes(chunk_arr) as usize;
        let Some(next) = at.checked_add(chunk_size) else { return Ok((None, None)) };
        if chunk_size < 8 || next > size {
            return Ok((None, None));
        }
        if chunk == axml::STRING_POOL_TYPE {
            return Ok(match axml::read_pool(bytes, at) {
                Ok((pool, _)) => (Some(pool), None),
                Err(error) => (None, Some(string_pool_reason(at, &error))),
            });
        }
        at = next;
    }
    Ok((None, None))
}

struct LocaleScan {
    tags: BTreeSet<String>,
    malformed: bool,
    capped: bool,
    depth_limited: bool,
}

fn resource_locales(bytes: &[u8], deadline: std::time::Instant) -> Result<(Vec<String>, Option<String>), String> {
    let mut scan = LocaleScan { tags: BTreeSet::new(), malformed: false, capped: false, depth_limited: false };
    if bytes.len() < 12 {
        return Ok((Vec::new(), None));
    }
    let header = u16::from_le_bytes(bytes.get(2..4).ok_or("resource table header is truncated")?.try_into().unwrap_or([0, 0])) as usize;
    let size = u32::from_le_bytes(bytes.get(4..8).ok_or("resource table header is truncated")?.try_into().unwrap_or([0, 0, 0, 0])) as usize;
    if header < 8 || header > bytes.len() || size < header || size > bytes.len() {
        return Ok((Vec::new(), Some("locale walk stopped on a malformed resource chunk".into())));
    }
    walk_locale_chunks(bytes, header, size, 0, deadline, &mut scan)?;
    let mut reasons = Vec::new();
    if scan.capped {
        reasons.push("locale list stopped at 64 tags");
    }
    if scan.depth_limited {
        reasons.push("locale walk stopped at the nesting limit");
    }
    if scan.malformed {
        reasons.push("locale walk stopped on a malformed resource chunk");
    }
    let reason = if reasons.is_empty() { None } else { Some(reasons.join("; ")) };
    Ok((scan.tags.into_iter().take(64).collect(), reason))
}

fn walk_locale_chunks(bytes: &[u8], start: usize, end: usize, depth: usize, deadline: std::time::Instant, scan: &mut LocaleScan) -> Result<(), String> {
    check_deadline(deadline)?;
    obey_deadline()?;
    if scan.malformed || scan.capped || scan.depth_limited {
        return Ok(());
    }
    if depth > 8 {
        if start < end {
            scan.depth_limited = true;
        }
        return Ok(());
    }
    if start >= end || end > bytes.len() {
        return Ok(());
    }
    let mut at = start;
    while at.checked_add(8).is_some_and(|value| value <= end) {
        check_deadline(deadline)?;
        obey_deadline()?;
        let Some((chunk, header, chunk_size)) = chunk_header(bytes, at) else {
            scan.malformed = true;
            break;
        };
        let Some(next) = at.checked_add(chunk_size) else {
            scan.malformed = true;
            break;
        };
        if chunk_size < 8 || next > end || next <= at {
            scan.malformed = true;
            break;
        }
        if chunk == 0x0201 {
            if let Some(tag) = configured_locale(bytes, at, chunk_size) {
                if scan.tags.len() >= 64 {
                    scan.capped = true;
                    break;
                }
                scan.tags.insert(tag);
            }
        } else if chunk == 0x0200 {
            let header_len = header as usize;
            if header_len < 8 || header_len > chunk_size {
                scan.malformed = true;
                break;
            }
            if header_len < chunk_size {
                walk_locale_chunks(bytes, at + header_len, next, depth + 1, deadline, scan)?;
                if scan.malformed || scan.capped || scan.depth_limited {
                    break;
                }
            }
        }
        at = next;
    }
    Ok(())
}

fn chunk_header(bytes: &[u8], at: usize) -> Option<(u16, u16, usize)> {
    let kind = u16::from_le_bytes(bytes.get(at..at.checked_add(2)?)?.try_into().ok()?);
    let header = u16::from_le_bytes(bytes.get(at.checked_add(2)?..at.checked_add(4)?)?.try_into().ok()?);
    let size = u32::from_le_bytes(bytes.get(at.checked_add(4)?..at.checked_add(8)?)?.try_into().ok()?) as usize;
    Some((kind, header, size))
}

fn configured_locale(bytes: &[u8], at: usize, chunk_size: usize) -> Option<String> {
    let config_at = at.checked_add(20)?;
    let available = chunk_size.checked_sub(20)?;
    if available < 12 || config_at.checked_add(12)? > bytes.len() {
        return None;
    }
    let declared = u32::from_le_bytes(bytes.get(config_at..config_at.checked_add(4)?)?.try_into().ok()?) as usize;
    if declared < 12 {
        return None;
    }
    let readable = declared.min(available);
    let config_end = config_at.checked_add(readable)?;
    if config_end > bytes.len() {
        return None;
    }
    let config = bytes.get(config_at..config_end)?;
    let language = unpack_locale_field(config.get(8..10)?, b'a')?;
    if !(2..=3).contains(&language.len()) || !language.bytes().all(|byte| byte.is_ascii_lowercase()) {
        return None;
    }
    let region = match config.get(10..12).and_then(|field| unpack_locale_field(field, b'0')) {
        Some(region) if region_tag(&region) => region,
        _ => String::new(),
    };
    let script = if readable >= 40 { ascii_token(config.get(36..40)?) } else { String::new() };
    let variant = if readable >= 48 { ascii_token(config.get(40..48)?) } else { String::new() };
    let computed = readable >= 53 && config.get(52).copied().unwrap_or(0) != 0;
    let numbering = if readable >= 61 { ascii_token(config.get(53..61)?) } else { String::new() };
    let script_provided = !script.is_empty() && !computed;
    if !script_provided && variant.is_empty() && numbering.is_empty() {
        if region.is_empty() {
            return Some(language);
        }
        return Some(format!("{language}-r{region}"));
    }
    let mut tag = format!("b+{language}");
    if script_provided {
        tag.push('+');
        tag.push_str(&script);
    }
    if !region.is_empty() {
        tag.push('+');
        tag.push_str(&region);
    }
    if !variant.is_empty() {
        tag.push('+');
        tag.push_str(&variant);
    }
    if !numbering.is_empty() {
        tag.push_str("+u+nu+");
        tag.push_str(&numbering);
    }
    Some(tag)
}

fn region_tag(region: &str) -> bool {
    (region.len() == 2 && region.bytes().all(|byte| byte.is_ascii_uppercase()))
        || (region.len() == 3 && region.bytes().all(|byte| byte.is_ascii_digit()))
}

fn unpack_locale_field(bytes: &[u8], base: u8) -> Option<String> {
    if bytes.len() < 2 {
        return None;
    }
    if bytes[0] & 0x80 != 0 {
        let first = bytes[1] & 0x1f;
        let second = ((bytes[1] & 0xe0) >> 5).wrapping_add((bytes[0] & 0x03) << 3);
        let third = (bytes[0] & 0x7c) >> 2;
        let chars = [first.wrapping_add(base), second.wrapping_add(base), third.wrapping_add(base)];
        if chars.iter().any(|byte| !byte.is_ascii_alphanumeric()) {
            return None;
        }
        return String::from_utf8(chars.to_vec()).ok();
    }
    if bytes[0] == 0 {
        return Some(String::new());
    }
    let mut raw = Vec::new();
    for byte in bytes.iter().take(2).copied() {
        if byte == 0 {
            break;
        }
        if !byte.is_ascii_alphanumeric() {
            return None;
        }
        raw.push(byte);
    }
    String::from_utf8(raw).ok()
}

fn ascii_token(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|byte| *byte == 0).unwrap_or(bytes.len());
    let raw = &bytes[..end];
    if raw.is_empty() || raw.iter().any(|byte| !byte.is_ascii_alphanumeric()) {
        return String::new();
    }
    String::from_utf8(raw.to_vec()).unwrap_or_default()
}

fn resource_string_pools(bytes: &[u8], deadline: std::time::Instant) -> Result<(Vec<Vec<String>>, Option<String>), String> {
    let mut pools = Vec::new();
    let stopped = collect_string_pools(bytes, 0, bytes.len(), 0, deadline, &mut pools)?;
    Ok((pools, stopped))
}

const STRING_POOL_ERROR_PREFIX: &str = "string pool at resource byte offset ";

fn string_pool_reason(at: usize, error: &str) -> String {
    format!("{STRING_POOL_ERROR_PREFIX}{at} could not be decoded: {error}")
}

fn record_string_pool_reason(reason: &mut Option<String>, next: String) {
    match reason {
        None => *reason = Some(next),
        Some(existing) if existing.starts_with(STRING_POOL_ERROR_PREFIX) => {}
        Some(existing) if next.starts_with(STRING_POOL_ERROR_PREFIX) => {
            let previous = std::mem::take(existing);
            *existing = format!("{next}; {previous}");
        }
        Some(_) => {}
    }
}

fn collect_string_pools(bytes: &[u8], start: usize, end: usize, depth: usize, deadline: std::time::Instant, out: &mut Vec<Vec<String>>) -> Result<Option<String>, String> {
    check_deadline(deadline)?;
    obey_deadline()?;
    if start > end || end > bytes.len() {
        return Ok(Some("resource chunk bounds stopped string extraction".into()));
    }
    if depth > 8 {
        return Ok(if start < end { Some("string extraction stopped at the nesting limit".into()) } else { None });
    }
    if start >= end || start.checked_add(8).map(|value| value > end).unwrap_or(true) {
        return Ok(None);
    }
    let mut at = start;
    if depth == 0 && end >= 12 {
        let header = u16::from_le_bytes(bytes.get(2..4).and_then(|item| item.try_into().ok()).unwrap_or([0, 0])) as usize;
        let size = u32::from_le_bytes(bytes.get(4..8).and_then(|item| item.try_into().ok()).unwrap_or([0, 0, 0, 0])) as usize;
        if size > end || header > end {
            return Ok(Some("resource chunk bounds stopped string extraction".into()));
        }
        if header >= 8 && header < size {
            at = header;
        }
    }
    let mut reason: Option<String> = None;
    while at.checked_add(8).is_some_and(|value| value <= end) {
        check_deadline(deadline)?;
        let Some((chunk, header, chunk_size)) = chunk_header(bytes, at) else {
            reason = Some("resource chunk bounds stopped string extraction".into());
            break;
        };
        let Some(next) = at.checked_add(chunk_size) else {
            reason = Some("resource chunk bounds stopped string extraction".into());
            break;
        };
        if chunk_size < 8 || next > end || next <= at {
            reason = Some("resource chunk bounds stopped string extraction".into());
            break;
        }
        if chunk == axml::STRING_POOL_TYPE {
            match axml::read_pool(bytes, at) {
                Ok((pool, _)) => out.push(pool),
                Err(error) => {
                    record_string_pool_reason(&mut reason, string_pool_reason(at, &error));
                }
            }
        } else if header >= 8 && (header as usize) < chunk_size {
            if let Some(child) = collect_string_pools(bytes, at + header as usize, next, depth + 1, deadline, out)? {
                record_string_pool_reason(&mut reason, child);
            }
        }
        at = next;
    }
    Ok(reason)
}

fn take_string_budget(strings: Vec<String>, per_table: Option<usize>, remaining: &mut usize, total_capped: bool) -> (Vec<String>, bool) {
    let mut kept = Vec::new();
    let mut used = 0usize;
    for text in strings {
        let len = text.len();
        if per_table.is_some_and(|max| used.saturating_add(len) > max) || (total_capped && len > *remaining) {
            return (kept, true);
        }
        used = used.saturating_add(len);
        if total_capped {
            *remaining = remaining.saturating_sub(len);
        }
        kept.push(text);
    }
    (kept, false)
}

fn positive_limit(map: &BTreeMap<String, Json>, key: &str) -> Result<Option<usize>, String> {
    match map.get(key) {
        None => Ok(None),
        Some(value) => {
            let parsed = json_usize(value, key)?;
            if parsed == 0 {
                return Err(format!("{key} must be a positive integer"));
            }
            Ok(Some(parsed))
        }
    }
}

fn check_deadline(deadline: std::time::Instant) -> Result<(), String> {
    if std::time::Instant::now() >= deadline {
        Err("decode_timeout_ms elapsed before decoding finished".into())
    } else {
        Ok(())
    }
}

struct Snapshot { profile: &'static str, kind: Option<u32>, magic_offset: Option<usize>, header: Vec<u32>, note: Option<String> }

fn find_snapshot(bytes: &[u8]) -> Result<Snapshot, String> {
    let magic = [0xf5, 0xf5, 0xdc, 0xdc];
    let Some(at) = find_within(bytes, &magic)? else {
        return Ok(Snapshot { profile: "not-observed", kind: None, magic_offset: None, header: Vec::new(), note: None });
    };
    let mut header = Vec::new();
    let mut cursor = at + 4;
    while header.len() < 8 && cursor + 4 <= bytes.len() {
        header.push(u32::from_le_bytes(bytes[cursor..cursor + 4].try_into().unwrap()));
        cursor += 4;
    }
    if at.checked_add(20).map(|end| end > bytes.len()).unwrap_or(true) {
        return Ok(Snapshot { profile: "magic-only", kind: None, magic_offset: Some(at), header, note: Some("snapshot header is shorter than the defined 20-byte header".into()) });
    }
    let length = i64::from_le_bytes(bytes[at + 4..at + 12].try_into().unwrap());
    let kind_raw = i64::from_le_bytes(bytes[at + 12..at + 20].try_into().unwrap());
    if length < 0 || length.checked_add(4).map(|full| full < 20).unwrap_or(true) {
        return Ok(Snapshot { profile: "magic-only", kind: None, magic_offset: Some(at), header, note: Some("snapshot length field does not cover the header".into()) });
    }
    let mut note = None;
    if let Some(full) = length.checked_add(4) {
        if full as u64 > (bytes.len().saturating_sub(at)) as u64 {
            note = Some("snapshot length extends past the library bytes".into());
        }
    }
    let (kind, profile) = if (0..0x1_0000).contains(&kind_raw) {
        let kind = kind_raw as u32;
        let profile = match kind {
            0 => "full",
            1 => "full-jit",
            2 => "full-aot",
            3 => "module",
            4 => "invalid",
            _ => "other",
        };
        (Some(kind), profile)
    } else {
        (None, "other")
    };
    Ok(Snapshot { profile, kind, magic_offset: Some(at), header, note })
}

fn scan_strings(bytes: &[u8], prefix: &str, limit: usize, run_bytes: usize, contains: Option<&str>) -> Result<(Vec<String>, bool), String> {
    let mut found = Vec::new();
    let needle = prefix.as_bytes();
    let mut at = 0usize;
    while at + needle.len() < bytes.len() && found.len() < limit {
        if at % 65_536 == 0 {
            obey_deadline()?;
        }
        if bytes[at..].starts_with(needle) {
            let end = bytes[at..].iter().take(run_bytes).position(|byte| *byte == 0 || *byte < 0x20).unwrap_or(run_bytes.min(bytes.len() - at));
            if let Ok(text) = std::str::from_utf8(&bytes[at..at + end]) {
                if !text.is_empty() && contains.map(|needle| text.contains(needle)).unwrap_or(true) {
                    found.push(text.to_string());
                }
            }
            at += end.max(1);
        } else {
            at += 1;
        }
    }
    let limited = found.len() >= limit;
    Ok((found, limited))
}

fn scan_tokens(bytes: &[u8], limit: usize, token_bytes: usize, contains: Option<&str>) -> Result<(Vec<String>, bool), String> {
    let mut found = Vec::new();
    let mut at = 0usize;
    while at < bytes.len() && found.len() < limit {
        if at % 65_536 == 0 {
            obey_deadline()?;
        }
        if bytes[at].is_ascii_alphabetic() {
            let end = bytes[at..].iter().take(token_bytes).position(|byte| !byte.is_ascii_alphanumeric() && *byte != b'_' && *byte != b'$').unwrap_or(token_bytes.min(bytes.len() - at));
            if (3..token_bytes).contains(&end) {
                if let Ok(text) = std::str::from_utf8(&bytes[at..at + end]) {
                    if text.chars().next().is_some_and(|ch| ch.is_ascii_uppercase()) && contains.map(|needle| text.contains(needle)).unwrap_or(true) {
                        found.push(text.to_string());
                    }
                }
            }
            at += end.max(1);
        } else {
            at += 1;
        }
    }
    let limited = found.len() >= limit;
    Ok((found, limited))
}

fn policy_limit(policy: Option<&BTreeMap<String, Json>>, key: &str, default: usize) -> Result<usize, String> {
    match policy.and_then(|map| map.get(key)) {
        None => Ok(default),
        Some(value) => json_usize(value, key),
    }
}

fn page_named(result: &Json, view: &Json, evidence: &str) -> Result<Json, String> {
    let map = object(view)?;
    if required(map, "kind")? != "android-jni" {
        return Err("JNI views use kind android-jni.".into());
    }
    let collection = required(map, "collection")?;
    let allowed: &[&str] = match collection {
        "declarations" => &["kind", "offset", "limit", "indices", "collection", "fields", "declaration_ids", "descriptors", "class_names", "method_names"],
        "libraries" => &["kind", "offset", "limit", "indices", "collection", "fields", "library_ids", "abis"],
        "candidates" => &["kind", "offset", "limit", "indices", "collection", "fields", "candidate_ids", "declaration_ids", "library_ids"],
        "bindings" => &["kind", "offset", "limit", "indices", "collection", "fields", "declaration_ids", "abis", "statuses"],
        other => return Err(format!("Unknown JNI collection {other}")),
    };
    reject_unknown(map, allowed)?;
    let rows = result.get(collection)?.array()?;
    let selected = match collection {
        "declarations" => filter_rows(rows, &[
            ("declaration_id", "declaration_ids"),
            ("descriptor", "descriptors"),
            ("class_name", "class_names"),
            ("method_name", "method_names"),
        ], map)?,
        "libraries" => filter_rows(rows, &[("library_id", "library_ids"), ("abi", "abis")], map)?,
        "candidates" => filter_rows(rows, &[
            ("candidate_id", "candidate_ids"),
            ("declaration_id", "declaration_ids"),
            ("library_id", "library_ids"),
        ], map)?,
        "bindings" => filter_rows(rows, &[
            ("declaration_id", "declaration_ids"),
            ("abi", "abis"),
            ("status", "statuses"),
        ], map)?,
        _ => Vec::new(),
    };
    page_rows(collection, &selected, map, evidence)
}

fn page_signature(result: &Json, view: &Json, evidence: &str) -> Result<Json, String> {
    let map = object(view)?;
    let collection = required(map, "collection")?;
    reject_unknown(map, &["ids", "schemes", "signer_ids", "offset", "limit", "collection", "fields"])?;
    let rows = result.get(match collection {
        "signers" | "digests" | "lineage" => collection,
        other => return Err(format!("Unknown signature collection {other}")),
    })?.array()?;
    let id_key = if collection == "signers" { "id" } else { "signer_id" };
    let selected = filter_rows(rows, &[("id", "ids"), ("scheme", "schemes"), (id_key, "signer_ids")], map)?;
    page_rows(collection, &selected, map, evidence)
}

fn reject_unknown(map: &BTreeMap<String, Json>, allowed: &[&str]) -> Result<(), String> {
    for key in map.keys() {
        if !allowed.iter().any(|name| name == key) {
            return Err(format!("unexpected view field {key}"));
        }
    }
    Ok(())
}

fn filter_rows<'a>(rows: &'a [Json], keys: &[(&str, &str)], map: &BTreeMap<String, Json>) -> Result<Vec<&'a Json>, String> {
    let mut filters = Vec::new();
    for (row_key, arg_key) in keys {
        filters.push((*row_key, string_list(map.get(*arg_key))?));
    }
    let mut selected = Vec::new();
    for row in rows {
        let mut keep = true;
        for (row_key, expected) in &filters {
            if !row_selected(row, row_key, expected.as_deref()) {
                keep = false;
                break;
            }
        }
        if keep {
            selected.push(row);
        }
    }
    Ok(selected)
}

fn row_selected(row: &Json, key: &str, expected: Option<&[String]>) -> bool {
    let Some(expected) = expected else { return true };
    if expected.is_empty() {
        return false;
    }
    if row.get(key).and_then(|value| value.text()).ok().is_some_and(|text| expected.iter().any(|item| item == text)) {
        return true;
    }
    let plural = format!("{key}s");
    row.get(key).and_then(|value| value.array()).ok().is_some_and(|items| items.iter().any(|value| value.text().ok().is_some_and(|text| expected.iter().any(|item| item == text))))
        || row.get(&plural).and_then(|value| value.array()).ok().is_some_and(|items| items.iter().any(|value| value.text().ok().is_some_and(|text| expected.iter().any(|item| item == text))))
}

fn page_rows(collection: &str, rows: &[&Json], map: &BTreeMap<String, Json>, evidence: &str) -> Result<Json, String> {
    let offset = map.get("offset").map(|value| json_usize(value, "offset")).transpose()?.unwrap_or(0);
    let limit = map.get("limit").map(|value| json_usize(value, "limit")).transpose()?.unwrap_or(64);
    if limit == 0 {
        return Err("view limit must be positive".into());
    }
    let fields = string_list(map.get("fields"))?;
    let indexed = if let Some(indices) = index_list(map.get("indices"))? {
        if indices.is_empty() {
            Vec::new()
        } else {
            indices.iter().filter_map(|index| rows.get(*index).copied()).collect()
        }
    } else {
        rows.to_vec()
    };
    let mut page = Vec::new();
    for row in indexed.iter().skip(offset).take(limit) {
        page.push(project_fields(row, fields.as_deref())?);
    }
    Ok(obj(&[
        ("kind", s(collection)),
        ("parent_evidence_id", s(evidence)),
        ("items", Json::Arr(page.clone())),
        ("coverage", page_coverage(offset, page.len(), indexed.len())),
    ]))
}

fn index_list(value: Option<&Json>) -> Result<Option<Vec<usize>>, String> {
    let Some(value) = value else { return Ok(None) };
    let array = value.array().map_err(|_| "indices must be an array".to_string())?;
    let mut items = Vec::new();
    for item in array {
        items.push(json_usize(item, "indices")?);
    }
    Ok(Some(items))
}

fn project_fields(row: &Json, fields: Option<&[String]>) -> Result<Json, String> {
    let Some(fields) = fields else { return Ok(row.clone()) };
    let map = object(row)?;
    let mut out = BTreeMap::new();
    for field in fields {
        if let Some(value) = map.get(field) {
            out.insert(field.clone(), value.clone());
        }
    }
    Ok(Json::Obj(out.into()))
}
