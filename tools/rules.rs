use std::{env, process::{self, Command}};

fn product_path(path: &str) -> bool {
    ["core/", "gui/", "launcher/", "platform/", "res/"]
        .iter()
        .any(|prefix| path.starts_with(prefix))
        || !path.contains('/')
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let [base, candidate] = env::args_os().skip(1).collect::<Vec<_>>().try_into()
        .map_err(|_| "usage: rules BASE CANDIDATE")?;
    let diff = Command::new("git")
        .args(["diff", "--name-only", "-z", "--diff-filter=ACMRT"])
        .arg(base)
        .arg(candidate)
        .arg("--")
        .output()?;
    if !diff.status.success() {
        return Err(format!("could not inspect proposed merge: {}", String::from_utf8_lossy(&diff.stderr)).into());
    }

    let mut violations = 0;
    for name in diff.stdout.split(|byte| *byte == 0).filter(|name| !name.is_empty()) {
        let path = String::from_utf8_lossy(name);
        let extension = path.rsplit_once('.').map(|(_, suffix)| suffix.to_ascii_lowercase());
        match extension.as_deref() {
            Some("html" | "htm" | "xhtml" | "css" | "js" | "mjs" | "cjs" | "jsx" | "ts" | "tsx" | "vue" | "svelte") => {
                if product_path(&path) {
                    eprintln!("R6 violation: web source file in the product tree at {path:?}");
                    violations += 1;
                } else {
                    println!("R6 review: confirm {path:?} is necessary and outside the runtime UI");
                }
            }
            Some("java" | "kt" | "kts" | "c" | "h" | "cpp" | "cc" | "m" | "mm" | "swift" | "go" | "py" | "rb") => {
                println!("R1/R15 review: verify the Rust alternative and necessity of {path:?}");
            }
            _ => {}
        }
    }
    if violations != 0 {
        process::exit(1);
    }
    println!("Browser UI source check passed. Complete the R1–R21 review before merging.");
    Ok(())
}
