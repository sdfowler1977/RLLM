#![allow(dead_code, unused_imports)]
extern crate self as rea_native;
include!("../core/lib.rs");

pub fn exchange(_: &std::path::Path, _line: &str) -> String {
    String::from("{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"tools\":[]}}")
}

#[path = "twin/check_report.rs"]
mod check_report;

struct Pool {
    entries: Vec<Vec<u8>>,
    utf8: std::collections::BTreeMap<String, u16>,
}

impl Pool {
    fn new() -> Pool {
        Pool {
            entries: Vec::new(),
            utf8: std::collections::BTreeMap::new(),
        }
    }
    fn push(&mut self, bytes: Vec<u8>) -> u16 {
        self.entries.push(bytes);
        self.entries.len() as u16
    }
    fn utf8(&mut self, text: &str) -> u16 {
        if let Some(index) = self.utf8.get(text) {
            return *index;
        }
        let mut bytes = vec![1u8];
        bytes.extend_from_slice(&(text.len() as u16).to_be_bytes());
        bytes.extend_from_slice(text.as_bytes());
        let index = self.push(bytes);
        self.utf8.insert(text.to_string(), index);
        index
    }
    fn class(&mut self, name: u16) -> u16 {
        let mut bytes = vec![7u8];
        bytes.extend_from_slice(&name.to_be_bytes());
        self.push(bytes)
    }
    fn string(&mut self, text_index: u16) -> u16 {
        let mut bytes = vec![8u8];
        bytes.extend_from_slice(&text_index.to_be_bytes());
        self.push(bytes)
    }
    fn name_and_type(&mut self, name: u16, descriptor: u16) -> u16 {
        let mut bytes = vec![12u8];
        bytes.extend_from_slice(&name.to_be_bytes());
        bytes.extend_from_slice(&descriptor.to_be_bytes());
        self.push(bytes)
    }
    fn field_ref(&mut self, class: u16, nat: u16) -> u16 {
        let mut bytes = vec![9u8];
        bytes.extend_from_slice(&class.to_be_bytes());
        bytes.extend_from_slice(&nat.to_be_bytes());
        self.push(bytes)
    }
    fn method_ref(&mut self, class: u16, nat: u16) -> u16 {
        let mut bytes = vec![10u8];
        bytes.extend_from_slice(&class.to_be_bytes());
        bytes.extend_from_slice(&nat.to_be_bytes());
        self.push(bytes)
    }
    fn bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&((self.entries.len() + 1) as u16).to_be_bytes());
        for entry in &self.entries {
            out.extend_from_slice(entry);
        }
        out
    }
}

fn u2(value: u16) -> Vec<u8> {
    value.to_be_bytes().to_vec()
}

fn u4(value: u32) -> Vec<u8> {
    value.to_be_bytes().to_vec()
}

fn code_attribute(
    code_name: u16,
    max_stack: u16,
    max_locals: u16,
    code: &[u8],
    exceptions: &[(u16, u16, u16, u16)],
    lines_name: u16,
    lines: &[(u16, u16)],
    locals_name: u16,
    locals: &[(u16, u16, u16, u16, u16)],
) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&u2(max_stack));
    body.extend_from_slice(&u2(max_locals));
    body.extend_from_slice(&u4(code.len() as u32));
    body.extend_from_slice(code);
    body.extend_from_slice(&u2(exceptions.len() as u16));
    for entry in exceptions {
        body.extend_from_slice(&u2(entry.0));
        body.extend_from_slice(&u2(entry.1));
        body.extend_from_slice(&u2(entry.2));
        body.extend_from_slice(&u2(entry.3));
    }
    body.extend_from_slice(&u2(2));
    let mut line_table = Vec::new();
    line_table.extend_from_slice(&u2(lines.len() as u16));
    for (start, line) in lines {
        line_table.extend_from_slice(&u2(*start));
        line_table.extend_from_slice(&u2(*line));
    }
    body.extend_from_slice(&u2(lines_name));
    body.extend_from_slice(&u4(line_table.len() as u32));
    body.extend_from_slice(&line_table);
    let mut local_table = Vec::new();
    local_table.extend_from_slice(&u2(locals.len() as u16));
    for (start, length, name, descriptor, index) in locals {
        local_table.extend_from_slice(&u2(*start));
        local_table.extend_from_slice(&u2(*length));
        local_table.extend_from_slice(&u2(*name));
        local_table.extend_from_slice(&u2(*descriptor));
        local_table.extend_from_slice(&u2(*index));
    }
    body.extend_from_slice(&u2(locals_name));
    body.extend_from_slice(&u4(local_table.len() as u32));
    body.extend_from_slice(&local_table);
    let mut out = Vec::new();
    out.extend_from_slice(&u2(code_name));
    out.extend_from_slice(&u4(body.len() as u32));
    out.extend_from_slice(&body);
    out
}

fn annotations_attribute(
    name: u16,
    type_index: u16,
    element_name: u16,
    element_value: u16,
) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&u2(1));
    body.extend_from_slice(&u2(type_index));
    body.extend_from_slice(&u2(1));
    body.extend_from_slice(&u2(element_name));
    body.push(b's');
    body.extend_from_slice(&u2(element_value));
    let mut out = Vec::new();
    out.extend_from_slice(&u2(name));
    out.extend_from_slice(&u4(body.len() as u32));
    out.extend_from_slice(&body);
    out
}

fn class_file() -> Vec<u8> {
    let mut pool = Pool::new();
    let this_name = pool.utf8("com/example/Loader");
    let this_class = pool.class(this_name);
    let object_name = pool.utf8("java/lang/Object");
    let object_class = pool.class(object_name);
    let string_desc = pool.utf8("Ljava/lang/String;");
    let init_name = pool.utf8("<init>");
    let void_desc = pool.utf8("()V");
    let init_nat = pool.name_and_type(init_name, void_desc);
    let object_init = pool.method_ref(object_class, init_nat);
    let load_name = pool.utf8("load");
    let string_param = pool.utf8("(Ljava/lang/String;)V");
    let load_nat = pool.name_and_type(load_name, string_param);
    let endpoint_name = pool.utf8("endpoint");
    let endpoint_nat = pool.name_and_type(endpoint_name, string_desc);
    let endpoint_field = pool.field_ref(this_class, endpoint_nat);
    let http_get_name = pool.utf8("httpGet");
    let http_get_nat = pool.name_and_type(http_get_name, string_param);
    let http_get_ref = pool.method_ref(this_class, http_get_nat);
    let get_name = pool.utf8("getEndpoint");
    let get_desc = pool.utf8("()Ljava/lang/String;");
    let get_nat = pool.name_and_type(get_name, get_desc);
    let get_ref = pool.method_ref(this_class, get_nat);
    let url_text = pool.utf8("https://example.invalid/config.json");
    let url_string = pool.string(url_text);
    let code_name = pool.utf8("Code");
    let lines_name = pool.utf8("LineNumberTable");
    let locals_name = pool.utf8("LocalVariableTable");
    let annotations_name = pool.utf8("RuntimeVisibleAnnotations");
    let marker = pool.utf8("Lcom/example/Marker;");
    let value_name = pool.utf8("value");
    let marker_value = pool.utf8("endpoint");
    let this_word = pool.utf8("this");
    let loader_desc = pool.utf8("Lcom/example/Loader;");
    let arg0_name = pool.utf8("arg0");
    let error_name = pool.utf8("error");
    let throwable_desc = pool.utf8("Ljava/lang/Throwable;");
    let source_name = pool.utf8("SourceFile");
    let loader_source = pool.utf8("Loader.java");
    let safe_name = pool.utf8("safe");

    let mut out = Vec::new();
    out.extend_from_slice(&[0xCA, 0xFE, 0xBA, 0xBE]);
    out.extend_from_slice(&u2(0));
    out.extend_from_slice(&u2(52));
    out.extend_from_slice(&pool.bytes());
    out.extend_from_slice(&u2(0x0021));
    out.extend_from_slice(&u2(this_class));
    out.extend_from_slice(&u2(object_class));
    out.extend_from_slice(&u2(0));
    out.extend_from_slice(&u2(1));
    out.extend_from_slice(&u2(0x0001));
    out.extend_from_slice(&u2(endpoint_name));
    out.extend_from_slice(&u2(string_desc));
    out.extend_from_slice(&u2(0));

    let mut methods: Vec<Vec<u8>> = Vec::new();
    let init_code = vec![0x2a, 0xb7, (object_init >> 8) as u8, object_init as u8, 0xb1];
    let mut init_method = Vec::new();
    init_method.extend_from_slice(&u2(0x0001));
    init_method.extend_from_slice(&u2(init_name));
    init_method.extend_from_slice(&u2(void_desc));
    init_method.extend_from_slice(&u2(1));
    init_method.extend_from_slice(&code_attribute(
        code_name,
        1,
        1,
        &init_code,
        &[],
        lines_name,
        &[(0, 5)],
        locals_name,
        &[(0, 5, this_word, loader_desc, 0)],
    ));
    methods.push(init_method);

    let load_code = vec![
        0x12, url_string as u8, 0x4d, 0x2c, 0xb8, (http_get_ref >> 8) as u8,
        http_get_ref as u8, 0x2a, 0x2c, 0xb5, (endpoint_field >> 8) as u8,
        endpoint_field as u8, 0x2a, 0xb6, (get_ref >> 8) as u8, get_ref as u8, 0xb0,
    ];
    let mut load_method = Vec::new();
    load_method.extend_from_slice(&u2(0x0001));
    load_method.extend_from_slice(&u2(load_name));
    load_method.extend_from_slice(&u2(string_param));
    load_method.extend_from_slice(&u2(1));
    load_method.extend_from_slice(&code_attribute(
        code_name,
        2,
        3,
        &load_code,
        &[],
        lines_name,
        &[(0, 10), (2, 11), (4, 12), (7, 13), (9, 14), (12, 15), (13, 16), (16, 17)],
        locals_name,
        &[
            (0, 18, this_word, loader_desc, 0),
            (0, 18, arg0_name, string_desc, 1),
            (2, 16, endpoint_name, string_desc, 2),
        ],
    ));
    methods.push(load_method);

    let http_code = vec![0xb1];
    let mut http_method = Vec::new();
    http_method.extend_from_slice(&u2(0x0009));
    http_method.extend_from_slice(&u2(http_get_name));
    http_method.extend_from_slice(&u2(string_param));
    http_method.extend_from_slice(&u2(1));
    http_method.extend_from_slice(&code_attribute(
        code_name,
        0,
        1,
        &http_code,
        &[],
        lines_name,
        &[(0, 20)],
        locals_name,
        &[],
    ));
    methods.push(http_method);

    let get_code = vec![0x2a, 0xb4, (endpoint_field >> 8) as u8, endpoint_field as u8, 0xb0];
    let mut get_method = Vec::new();
    get_method.extend_from_slice(&u2(0x0001));
    get_method.extend_from_slice(&u2(get_name));
    get_method.extend_from_slice(&u2(get_desc));
    get_method.extend_from_slice(&u2(1));
    get_method.extend_from_slice(&code_attribute(
        code_name,
        1,
        1,
        &get_code,
        &[],
        lines_name,
        &[(0, 30)],
        locals_name,
        &[(0, 5, this_word, loader_desc, 0)],
    ));
    methods.push(get_method);

    let safe_code = vec![0x2b, 0xb8, (http_get_ref >> 8) as u8, http_get_ref as u8, 0xb1, 0x4d, 0xb1];
    let mut safe_method = Vec::new();
    safe_method.extend_from_slice(&u2(0x0009));
    safe_method.extend_from_slice(&u2(safe_name));
    safe_method.extend_from_slice(&u2(string_param));
    safe_method.extend_from_slice(&u2(2));
    safe_method.extend_from_slice(&code_attribute(
        code_name,
        1,
        3,
        &safe_code,
        &[(0, 4, 5, 0)],
        lines_name,
        &[(0, 40), (1, 41), (4, 42)],
        locals_name,
        &[
            (0, 5, arg0_name, string_desc, 1),
            (5, 2, error_name, throwable_desc, 2),
        ],
    ));
    safe_method.extend_from_slice(&annotations_attribute(
        annotations_name,
        marker,
        value_name,
        marker_value,
    ));
    methods.push(safe_method);

    out.extend_from_slice(&u2(methods.len() as u16));
    for method in methods {
        out.extend_from_slice(&method);
    }
    out.extend_from_slice(&u2(2));
    let mut source_attribute = Vec::new();
    source_attribute.extend_from_slice(&u2(loader_source));
    out.extend_from_slice(&u2(source_name));
    out.extend_from_slice(&u4(source_attribute.len() as u32));
    out.extend_from_slice(&source_attribute);
    out.extend_from_slice(&annotations_attribute(
        annotations_name,
        marker,
        value_name,
        marker_value,
    ));
    out
}

const JS_SOURCE: &str = r#"import { readFile } from "./io.js";

const ENDPOINT = "https://example.invalid/api/items.json";

function loadConfig(path) {
  const raw = readFile(path);
  return raw;
}

function request(url) {
  const response = fetch(url);
  return response;
}

function sync() {
  return fetch("https://example.invalid/api/items.json");
}

class Client {
  constructor(base) {
    this.base = base;
  }

  collect(items) {
    return items.map((item) => item.id);
  }
}

export { loadConfig, request };
"#;

fn jget<'a>(value: &'a Json, key: &str) -> &'a Json {
    match value {
        Json::Obj(fields) => fields.get(key).unwrap_or(&Json::Null),
        _ => &Json::Null,
    }
}

fn jtext<'a>(value: &'a Json, key: &str) -> &'a str {
    match jget(value, key) {
        Json::Str(text) => text,
        _ => "",
    }
}

fn jarr<'a>(value: &'a Json, key: &str) -> &'a [Json] {
    match jget(value, key) {
        Json::Arr(items) => items,
        _ => &[],
    }
}

fn digest_graph(graph: &Json) {
    let nodes = jarr(graph, "nodes");
    let edges = jarr(graph, "edges");
    let mut index: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
    for (position, node) in nodes.iter().enumerate() {
        index.insert(jtext(node, "id").to_string(), position);
    }
    println!("--- nodes: {}", nodes.len());
    for (position, node) in nodes.iter().enumerate() {
        println!(
            "N{:03} {} | {} | {}",
            position,
            jtext(node, "kind"),
            jtext(node, "label"),
            jget(node, "properties").string()
        );
    }
    println!("--- edges: {}", edges.len());
    for edge in edges {
        let from = index.get(jtext(edge, "from")).copied().unwrap_or(9999);
        let to = index.get(jtext(edge, "to")).copied().unwrap_or(9999);
        println!(
            "E N{:03} -{}-> N{:03} {}",
            from,
            jtext(edge, "kind"),
            to,
            jget(edge, "properties").string()
        );
    }
}

fn show(label: &str, value: &Json) {
    println!("=== {} ===", label);
    println!("{}", value.string());
}

fn explore() {
    let directory = std::env::temp_dir().join("rllm_program_graph");
    std::fs::create_dir_all(&directory).expect("output directory");
    let class_path = directory.join("Loader.class");
    std::fs::write(&class_path, class_file()).expect("class fixture");
    let js_path = directory.join("app.js");
    std::fs::write(&js_path, JS_SOURCE).expect("js fixture");

    let java = program_graph::run(
        "program_graph_build",
        &obj(vec![
            ("path", s(class_path.to_str().unwrap_or(""))),
            ("graph_id", s("java-loader")),
        ]),
    )
    .expect("java build");
    digest_graph(&java);

    let javascript = program_graph::run(
        "program_graph_build",
        &obj(vec![
            ("path", s(js_path.to_str().unwrap_or(""))),
            ("graph_id", s("js-app")),
        ]),
    )
    .expect("js build");
    digest_graph(&javascript);

    for query in [
        r#"MATCH (s:CallSite) RETURN count(*) AS sites"#,
        r#"MATCH (s:CallSite {name: "httpGet"}) RETURN s.method AS method ORDER BY method ASC"#,
        r#"MATCH (r:Resource)-[:flows_to*1..3]->(x) RETURN x.kind AS kind ORDER BY kind ASC"#,
        r#"MATCH (s:CallSite) RETURN s.name AS site ORDER BY site ASC LIMIT 1 OFFSET 1"#,
        r#"MATCH (c:CallSite {name: "fetch"})-[:resolves_to]->(t) RETURN t.kind AS kind"#,
        r#"MATCH (r:Resource) RETURN r.value AS value ORDER BY value ASC"#,
    ] {
        let result = program_graph::run(
            "program_graph_query",
            &obj(vec![("query", s(query)), ("graph_id", s("java-loader"))]),
        );
        show(query, &result.unwrap_or(Json::Null));
    }

    let bad = program_graph::run(
        "program_graph_query",
        &obj(vec![
            ("query", s("MATCH (s:CallSite RETURN s")),
            ("graph_id", s("java-loader")),
        ]),
    );
    println!("=== malformed ===\n{:?}", bad.err());

    let sink = program_graph::run(
        "program_graph_query",
        &obj(vec![
            (
                "query",
                s("MATCH (s:CallSite {name: \"httpGet\"}) RETURN s.id AS id, s.method AS method"),
            ),
            ("graph_id", s("java-loader")),
        ]),
    )
    .expect("sink query");
    println!("=== sink candidates ===\n{}", sink.string());
}
// ------------------------------------------------------------- assertions

fn jnum(value: &Json, key: &str) -> u64 {
    match jget(value, key) {
        Json::Num(text) => text.parse().unwrap_or(0),
        _ => 0,
    }
}

fn jbool(value: &Json, key: &str) -> bool {
    matches!(jget(value, key), Json::Bool(flag) if *flag)
}

fn prop_text(node: &Json, key: &str) -> String {
    match jget(node, "properties") {
        Json::Obj(fields) => match fields.get(key) {
            Some(Json::Str(text)) => text.clone(),
            Some(Json::Num(text)) => text.clone(),
            Some(Json::Bool(flag)) => flag.to_string(),
            Some(other) => other.string(),
            None => String::new(),
        },
        _ => String::new(),
    }
}

fn nodes_of<'a>(graph: &'a Json, kind: &str) -> Vec<&'a Json> {
    jarr(graph, "nodes")
        .iter()
        .filter(|node| jtext(node, "kind") == kind)
        .collect()
}

fn edges_of<'a>(graph: &'a Json, kind: &str) -> Vec<&'a Json> {
    jarr(graph, "edges")
        .iter()
        .filter(|edge| jtext(edge, "kind") == kind)
        .collect()
}

fn node_by_label<'a>(graph: &'a Json, kind: &str, label: &str) -> Option<&'a Json> {
    nodes_of(graph, kind)
        .into_iter()
        .find(|node| jtext(node, "label") == label)
}

fn node_by_prop<'a>(graph: &'a Json, kind: &str, key: &str, value: &str) -> Option<&'a Json> {
    nodes_of(graph, kind)
        .into_iter()
        .find(|node| prop_text(node, key) == value)
}

fn node_id(node: &Json) -> String {
    jtext(node, "id").to_string()
}

fn has_edge(graph: &Json, kind: &str, from: &str, to: &str) -> bool {
    edges_of(graph, kind)
        .iter()
        .any(|edge| jtext(edge, "from") == from && jtext(edge, "to") == to)
}

fn edge_exists(graph: &Json, kind: &str, from: &Json, to: &Json) -> bool {
    has_edge(graph, kind, &node_id(from), &node_id(to))
}

fn query(graph_id: &str, text: &str) -> Json {
    program_graph::run(
        "program_graph_query",
        &obj(vec![("query", s(text)), ("graph_id", s(graph_id))]),
    )
    .unwrap_or_else(|error| panic!("query {text} failed: {error}"))
}

fn columns(result: &Json, name: &str) -> Vec<String> {
    jarr(result, "rows")
        .iter()
        .map(|row| match jget(row, name) {
            Json::Str(text) => text.clone(),
            Json::Num(text) => text.clone(),
            Json::Bool(flag) => flag.to_string(),
            _ => String::new(),
        })
        .collect()
}

fn keep(passed: &mut Vec<String>, name: &str, ok: bool) {
    if !ok {
        panic!("{name}");
    }
    passed.push(name.to_string());
}

fn output_directory() -> std::path::PathBuf {
    match std::env::args().nth(1) {
        Some(path) if !path.trim().is_empty() => std::path::PathBuf::from(path),
        _ => std::env::temp_dir().join("rllm_program_graph"),
    }
}

fn main() {
    let directory = output_directory();
    std::fs::create_dir_all(&directory).expect("program graph output directory");
    let class_path = directory.join("Loader.class");
    std::fs::write(&class_path, class_file()).expect("class fixture");
    let js_path = directory.join("app.js");
    std::fs::write(&js_path, JS_SOURCE).expect("javascript fixture");

    let mut passed: Vec<String> = Vec::new();

    let java = program_graph::run(
        "program_graph_build",
        &obj(vec![
            ("path", s(class_path.to_str().unwrap_or(""))),
            ("graph_id", s("java-loader")),
        ]),
    )
    .expect("a class file builds a program graph");
    let javascript = program_graph::run(
        "program_graph_build",
        &obj(vec![
            ("path", s(js_path.to_str().unwrap_or(""))),
            ("graph_id", s("js-app")),
        ]),
    )
    .expect("a javascript module builds a program graph");

    let loader = node_by_label(&java, "Type", "com.example.Loader");
    let object = node_by_label(&java, "Type", "java.lang.Object");
    keep(
        &mut passed,
        "the class file becomes a java program graph",
        jtext(&java, "language") == "java" && jtext(&java, "graph_id") == "java-loader",
    );
    keep(
        &mut passed,
        "the class file graph reports its caps and no truncation",
        !jbool(&java, "truncated")
            && jnum(&java, "dropped_nodes") == 0
            && jnum(&java, "dropped_edges") == 0
            && jnum(jget(&java, "caps"), "max_nodes") == 4096,
    );
    keep(
        &mut passed,
        "the class file reader names the class and its super class",
        loader.is_some()
            && object.is_some()
            && prop_text(loader.unwrap(), "major_version") == "52"
            && prop_text(loader.unwrap(), "internal_name") == "com/example/Loader"
            && edge_exists(&java, "extends", loader.unwrap(), object.unwrap()),
    );
    let method_labels: Vec<String> = nodes_of(&java, "Method")
        .iter()
        .map(|node| prop_text(node, "name"))
        .collect();
    keep(
        &mut passed,
        "the class file reader lists every method",
        method_labels == vec!["load", "httpGet", "getEndpoint", "safe"]
            && node_by_label(&java, "Constructor", "com.example.Loader.<init>()V").is_some(),
    );
    let load_parameter = nodes_of(&java, "Parameter")
        .into_iter()
        .find(|node| prop_text(node, "owner") == "com.example.Loader.load(Ljava/lang/String;)V");
    keep(
        &mut passed,
        "the class file reader reads the method descriptor",
        load_parameter.is_some()
            && prop_text(load_parameter.unwrap(), "type") == "Ljava/lang/String;"
            && prop_text(load_parameter.unwrap(), "index") == "0",
    );
    let endpoint_local = node_by_prop(&java, "Local", "name", "endpoint");
    keep(
        &mut passed,
        "the class file reader reads the local variable table",
        endpoint_local.is_some()
            && prop_text(endpoint_local.unwrap(), "index") == "2"
            && prop_text(endpoint_local.unwrap(), "method") == "load"
            && node_by_prop(&java, "Local", "name", "arg0").is_some()
            && node_by_prop(&java, "Local", "name", "this").is_some(),
    );
    let field = node_by_label(&java, "Field", "com.example.Loader.endpoint:Ljava/lang/String;");
    keep(
        &mut passed,
        "the class file reader reads the declared field",
        field.is_some() && prop_text(field.unwrap(), "name") == "endpoint",
    );
    keep(
        &mut passed,
        "the class file reader splits the bytecode into blocks",
        nodes_of(&java, "Block").len() == 6,
    );
    let handler = nodes_of(&java, "Statement")
        .into_iter()
        .find(|node| prop_text(node, "opcode") == "exception_handler");
    keep(
        &mut passed,
        "the class file reader reads the exception table",
        handler.is_some()
            && prop_text(handler.unwrap(), "catch_type") == "any"
            && prop_text(handler.unwrap(), "handler_pc") == "5"
            && prop_text(handler.unwrap(), "end_pc") == "4",
    );
    let annotation = node_by_label(&java, "Annotation", "Lcom/example/Marker;");
    let safe_method = node_by_prop(&java, "Method", "name", "safe");
    keep(
        &mut passed,
        "the class file reader reads runtime visible annotations",
        annotation.is_some()
            && safe_method.is_some()
            && edge_exists(&java, "annotates", annotation.unwrap(), safe_method.unwrap())
            && prop_text(annotation.unwrap(), "values").contains("endpoint"),
    );

    let resource = node_by_label(&java, "Resource", "https://example.invalid/config.json");
    let http_site = nodes_of(&java, "CallSite").into_iter().find(|node| {
        prop_text(node, "name") == "httpGet"
            && prop_text(node, "method") == "load(Ljava/lang/String;)V"
    });
    let http_call = node_by_prop(&java, "Call", "name", "httpGet");
    let http_method = node_by_prop(&java, "Method", "name", "httpGet");
    keep(
        &mut passed,
        "a string constant that names a url becomes a resource",
        resource.is_some() && prop_text(resource.unwrap(), "resource_kind") == "url",
    );
    keep(
        &mut passed,
        "the resource reaches the local slot that stores it",
        resource.is_some()
            && endpoint_local.is_some()
            && edge_exists(&java, "flows_to", resource.unwrap(), endpoint_local.unwrap()),
    );
    keep(
        &mut passed,
        "the stored value reaches the call that uses it",
        endpoint_local.is_some()
            && http_site.is_some()
            && edge_exists(&java, "flows_to", endpoint_local.unwrap(), http_site.unwrap())
            && edge_exists(&java, "reads", endpoint_local.unwrap(), http_site.unwrap()),
    );
    keep(
        &mut passed,
        "the resource is linked to the code that uses it",
        resource.is_some()
            && http_site.is_some()
            && edge_exists(&java, "resource_to_code", resource.unwrap(), http_site.unwrap()),
    );
    keep(
        &mut passed,
        "the call site resolves to the method it calls",
        http_site.is_some()
            && http_call.is_some()
            && http_method.is_some()
            && edge_exists(&java, "calls", http_site.unwrap(), http_call.unwrap())
            && edge_exists(&java, "resolves_to", http_call.unwrap(), http_method.unwrap()),
    );
    let store = nodes_of(&java, "Statement")
        .into_iter()
        .find(|node| {
            prop_text(node, "opcode") == "astore_n"
                && prop_text(node, "method") == "load(Ljava/lang/String;)V"
        });
    let put = nodes_of(&java, "Statement")
        .into_iter()
        .find(|node| prop_text(node, "opcode") == "putfield");
    let get = nodes_of(&java, "Statement")
        .into_iter()
        .find(|node| prop_text(node, "opcode") == "getfield");
    keep(
        &mut passed,
        "the store writes the local slot and keeps its line",
        store.is_some()
            && endpoint_local.is_some()
            && edge_exists(&java, "writes", store.unwrap(), endpoint_local.unwrap())
            && prop_text(store.unwrap(), "line") == "11",
    );
    keep(
        &mut passed,
        "the field write and the field read are both recorded",
        put.is_some()
            && get.is_some()
            && field.is_some()
            && edge_exists(&java, "writes", put.unwrap(), field.unwrap())
            && edge_exists(&java, "reads", field.unwrap(), get.unwrap()),
    );

    keep(
        &mut passed,
        "the javascript source becomes a javascript program graph",
        jtext(&javascript, "language") == "javascript"
            && node_by_label(&javascript, "Module", "app").is_some(),
    );
    let function_labels: Vec<String> = nodes_of(&javascript, "Function")
        .iter()
        .map(|node| prop_text(node, "name"))
        .collect();
    keep(
        &mut passed,
        "the javascript reader lists every declared function",
        function_labels == vec!["loadConfig", "request", "sync"],
    );
    keep(
        &mut passed,
        "the javascript reader reads a call and its argument",
        node_by_prop(&javascript, "CallSite", "name", "readFile").is_some()
            && node_by_prop(&javascript, "Call", "name", "readFile").is_some()
            && node_by_prop(&javascript, "Local", "name", "raw").is_some(),
    );
    let map_site = node_by_prop(&javascript, "CallSite", "name", "map");
    let lambda = nodes_of(&javascript, "Lambda").first().copied();
    keep(
        &mut passed,
        "the javascript reader resolves a callback to its lambda",
        map_site.is_some()
            && lambda.is_some()
            && edge_exists(&javascript, "resolves_to", map_site.unwrap(), lambda.unwrap()),
    );
    keep(
        &mut passed,
        "the javascript reader reads the class, its constructor and its method",
        node_by_label(&javascript, "Type", "Client").is_some()
            && node_by_label(&javascript, "Constructor", "Client.constructor").is_some()
            && node_by_label(&javascript, "Method", "Client.collect").is_some(),
    );
    let import_resource = node_by_label(&javascript, "Resource", "./io.js");
    let external_module = node_by_label(&javascript, "Module", "./io.js");
    let app_module = node_by_label(&javascript, "Module", "app");
    keep(
        &mut passed,
        "an import becomes a resource and an external module reference",
        import_resource.is_some()
            && external_module.is_some()
            && app_module.is_some()
            && prop_text(import_resource.unwrap(), "resource_kind") == "import"
            && edge_exists(&javascript, "references", app_module.unwrap(), external_module.unwrap()),
    );
    let fetch_resource =
        node_by_label(&javascript, "Resource", "https://example.invalid/api/items.json");
    let fetch_sites: Vec<&Json> = nodes_of(&javascript, "CallSite")
        .into_iter()
        .filter(|node| prop_text(node, "name") == "fetch")
        .collect();
    keep(
        &mut passed,
        "a url passed to fetch becomes a resource with a resource to code edge",
        fetch_resource.is_some()
            && fetch_sites.len() == 2
            && prop_text(fetch_resource.unwrap(), "source") == "fetch"
            && fetch_sites.iter().any(|site| {
                edge_exists(
                    &javascript,
                    "resource_to_code",
                    fetch_resource.unwrap(),
                    *site,
                )
            }),
    );
    let exported: Vec<String> = nodes_of(&javascript, "Local")
        .iter()
        .filter(|node| prop_text(node, "kind") == "export")
        .map(|node| prop_text(node, "name"))
        .collect();
    keep(
        &mut passed,
        "the javascript reader records the exported names",
        exported == vec!["loadConfig", "request"],
    );

    let sites = query("java-loader", "MATCH (s:CallSite) RETURN count(*) AS sites");
    keep(
        &mut passed,
        "a count query counts the call sites",
        columns(&sites, "sites") == vec!["4"] && jnum(&sites, "matched") == 4,
    );
    let named = query(
        "java-loader",
        r#"MATCH (s:CallSite {name: "httpGet"}) RETURN s.method AS method ORDER BY method ASC"#,
    );
    keep(
        &mut passed,
        "a property filter and an ordering select the right call sites",
        columns(&named, "method")
            == vec!["load(Ljava/lang/String;)V", "safe(Ljava/lang/String;)V"],
    );
    let walked = query(
        "java-loader",
        r#"MATCH (r:Resource)-[:flows_to*1..3]->(x) RETURN x.kind AS kind ORDER BY kind ASC"#,
    );
    keep(
        &mut passed,
        "a variable length path walks the dataflow forwards",
        columns(&walked, "kind") == vec!["CallSite", "Field", "Local", "Statement"],
    );
    let windowed = query(
        "java-loader",
        r#"MATCH (s:CallSite) RETURN s.name AS site ORDER BY site ASC LIMIT 1 OFFSET 1"#,
    );
    keep(
        &mut passed,
        "a limit and an offset select a window of the ordered rows",
        columns(&windowed, "site") == vec!["getEndpoint"],
    );
    let inequality = query(
        "java-loader",
        r#"MATCH (s:CallSite) WHERE s.name != "httpGet" RETURN s.name AS site ORDER BY site ASC"#,
    );
    keep(
        &mut passed,
        "an inequality filter removes the rows that match",
        columns(&inequality, "site") == vec!["<init>", "getEndpoint"],
    );
    let javascript_functions = query("js-app", "MATCH (f:Function) RETURN count(*) AS functions");
    keep(
        &mut passed,
        "the second graph answers its own query",
        columns(&javascript_functions, "functions") == vec!["3"],
    );
    let java_only = query(
        "java-loader",
        r#"MATCH (m:Method {name: "load"}) RETURN count(*) AS methods"#,
    );
    let javascript_only = query(
        "js-app",
        r#"MATCH (m:Method {name: "load"}) RETURN count(*) AS methods"#,
    );
    keep(
        &mut passed,
        "two graphs in one process do not share their nodes",
        columns(&java_only, "methods") == vec!["1"]
            && columns(&javascript_only, "methods") == vec!["0"]
            && program_graph::stored_ids().contains(&"java-loader".to_string())
            && program_graph::stored_ids().contains(&"js-app".to_string()),
    );
    let broken = program_graph::run(
        "program_graph_query",
        &obj(vec![
            ("query", s("MATCH (s:CallSite RETURN s")),
            ("graph_id", s("java-loader")),
        ]),
    );
    keep(
        &mut passed,
        "a malformed query is rejected with the reason",
        broken
            .err()
            .map(|error| error.contains("Query error"))
            .unwrap_or(false),
    );
    let unknown = program_graph::run(
        "program_graph_query",
        &obj(vec![
            ("query", s("MATCH (s:Nonexistent) RETURN s")),
            ("graph_id", s("java-loader")),
        ]),
    );
    keep(
        &mut passed,
        "an unknown node kind is rejected with the reason",
        unknown
            .err()
            .map(|error| error.contains("unknown node kind"))
            .unwrap_or(false),
    );

    let sink = node_id(http_site.expect("the load call site was read"));
    let slice = program_graph::run(
        "program_graph_slice",
        &obj(vec![("sink", s(&sink)), ("graph_id", s("java-loader"))]),
    )
    .expect("a slice runs");
    let slice_nodes = jarr(&slice, "nodes");
    let slice_ids: Vec<String> = slice_nodes.iter().map(|node| node_id(node)).collect();
    keep(
        &mut passed,
        "the slice reaches the local slot and the constant behind the call",
        jtext(&slice, "sink") == sink
            && jtext(&slice, "sink_kind") == "CallSite"
            && slice_ids.contains(&node_id(endpoint_local.unwrap()))
            && slice_ids.contains(&node_id(resource.unwrap()))
            && jnum(&slice, "size") == slice_nodes.len() as u64,
    );
    keep(
        &mut passed,
        "every node in the slice carries the edge that justifies it",
        slice_nodes.iter().all(|node| {
            let via = jget(node, "via");
            match via {
                Json::Obj(_) => !jtext(via, "edge_kind").is_empty(),
                _ => jnum(node, "depth") == 0,
            }
        }),
    );

    let reloaded = program_graph::Graph::from_json(&java).expect("a graph reads back");
    let mut without_stored = java.clone();
    if let Json::Obj(fields) = &mut without_stored {
        fields.remove("stored");
    }
    keep(
        &mut passed,
        "a graph reads back from its own json",
        reloaded.to_json().string() == without_stored.string(),
    );

    let summary = obj(vec![
        ("schema", s("1")),
        ("kind", s("program_graph_verification")),
        ("checks", Num(passed.len().to_string())),
        (
            "passed",
            Arr(passed.iter().map(|name| s(name)).collect()),
        ),
    ]);
    std::fs::write(
        directory.join("program-graph-results.json"),
        summary.string(),
    )
    .expect("summary write");
    println!(
        "Passed {} program graph checks: {}",
        passed.len(),
        passed.join("; ")
    );
    let names: Vec<&str> = passed.iter().map(String::as_str).collect();
    check_report::publish("program_graph", &names);
}

