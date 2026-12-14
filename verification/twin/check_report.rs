//! Writes the check report the runner sweep counts.
//! A group passes only when this process exits 0 and this file is a fresh
//! object with a positive `passed` list or integer. The names are the checks
//! that returned on this run.

pub fn publish(group: &str, names: &[&str]) {
    assert!(!names.is_empty(), "{group} ran no checks");
    let mut body = String::from("{\n  \"passed\": [");
    for (index, name) in names.iter().enumerate() {
        if index > 0 {
            body.push_str(", ");
        }
        body.push('"');
        for ch in name.chars() {
            match ch {
                '"' => body.push_str("\\\""),
                '\\' => body.push_str("\\\\"),
                '\n' => body.push_str("\\n"),
                '\r' => body.push_str("\\r"),
                '\t' => body.push_str("\\t"),
                ch if (ch as u32) < 0x20 => body.push_str(&format!("\\u{:04x}", ch as u32)),
                ch => body.push(ch),
            }
        }
        body.push('"');
    }
    body.push_str("]\n}\n");
    write(group, &body, names.len());
}

pub fn publish_count(group: &str, count: usize) {
    assert!(count > 0, "{group} ran no checks");
    write(group, &format!("{{\n  \"passed\": {count}\n}}\n"), count);
}

fn write(group: &str, body: &str, count: usize) {
    let file = format!("{}.json", group.replace('_', "-"));
    let dir = std::path::Path::new("output/checks");
    std::fs::create_dir_all(dir).unwrap_or_else(|error| panic!("output/checks: {error}"));
    let path = dir.join(file);
    std::fs::write(&path, body).unwrap_or_else(|error| panic!("{}: {error}", path.display()));
    println!("{count} {group} checks passed");
}
