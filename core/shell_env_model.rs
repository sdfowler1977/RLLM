//! Child-environment filter. Secret-shaped names are dropped. Ordinary names
//! stay, values included. The filter does not read the process environment
//! and it does not ask anyone to approve the removal.

pub const PATTERNS: &[&str] = &[
    "*_KEY",
    "*_TOKEN",
    "*_SECRET",
    "*_PASSWORD",
    "*PASSWORD*",
    "*_PASSWD",
    "*_CREDENTIAL",
    "*_CREDENTIALS",
];

const SUFFIXES: &[&str] = &[
    "_KEY",
    "_TOKEN",
    "_SECRET",
    "_PASSWORD",
    "_PASSWD",
    "_CREDENTIAL",
    "_CREDENTIALS",
];

const MARKERS: &[&str] = &["_KEY", "_TOKEN", "_SECRET", "_PASSWORD", "_PASSWD", "_CREDENTIAL"];

pub fn name_ok(name: &str) -> bool {
    let bytes = name.len();
    (1..=128).contains(&bytes)
        && name.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

/// A secret-shaped name. Matching is case-insensitive. `KEYBOARD` and
/// `TOKENIZER` are ordinary words and are kept. `PASSWORD` anywhere in the
/// name is removed, as is a delimited `_KEY`, `_TOKEN`, `_SECRET`,
/// `_PASSWORD`, `_PASSWD`, or `_CREDENTIAL`.
pub fn secret_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 128 || name.bytes().any(|byte| byte == 0 || byte == b'=') {
        return false;
    }
    let upper = name.to_ascii_uppercase();
    if upper.contains("PASSWORD") {
        return true;
    }
    if SUFFIXES.iter().any(|suffix| upper.ends_with(suffix)) {
        return true;
    }
    MARKERS.iter().any(|marker| upper.contains(marker))
}

/// Pairs that a tool child may see. Secret-shaped names are absent. The
/// order of the surviving pairs is unchanged.
pub fn child_env<'a>(pairs: &[(&'a str, &'a str)]) -> Vec<(&'a str, &'a str)> {
    pairs
        .iter()
        .copied()
        .filter(|(name, _)| !name.is_empty() && !name.contains('\0') && !name.contains('=') && !secret_name(name))
        .collect()
}

/// YOLO runs the filter with no prompt. Limited does the same for a read.
/// Any other mode does not stand down. The filter itself never asks.
pub fn stands_down(mode: &str, read_only: bool) -> bool {
    match mode {
        "yolo" => true,
        "limited" => read_only,
        _ => false,
    }
}

pub fn prompt_count(mode: &str) -> u32 {
    let _ = mode;
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_secret_shaped_var_is_absent_from_the_tool_child_env_and_a_normal_var_survives() {
        let pairs = [
            ("PATH", "/usr/bin"),
            ("HOME", "/home/me"),
            ("AWS_SECRET_ACCESS_KEY", "hidden-secret"),
            ("GITHUB_TOKEN", "hidden-token"),
            ("DB_PASSWORD", "hidden-password"),
            ("PASSWORD_FILE", "hidden-file"),
            ("LANG", "C"),
        ];
        let child = child_env(&pairs);
        assert!(child.iter().any(|(name, value)| *name == "PATH" && *value == "/usr/bin"));
        assert!(child.iter().any(|(name, value)| *name == "HOME" && *value == "/home/me"));
        assert!(child.iter().any(|(name, value)| *name == "LANG" && *value == "C"));
        assert!(child.iter().all(|(name, _)| !secret_name(name)));
        for dropped in ["AWS_SECRET_ACCESS_KEY", "GITHUB_TOKEN", "DB_PASSWORD", "PASSWORD_FILE"] {
            assert!(child.iter().all(|(name, _)| *name != dropped), "{dropped} reached the child");
        }
        assert!(child.iter().all(|(_, value)| !value.starts_with("hidden-")));
    }

    #[test]
    fn ordinary_words_and_lower_case_secrets_follow_the_pattern() {
        assert!(!secret_name("KEYBOARD"));
        assert!(!secret_name("TOKENIZER"));
        assert!(!secret_name("SECRETARY"));
        assert!(!secret_name("PATH"));
        assert!(secret_name("github_token"));
        assert!(secret_name("aws_secret_access_key"));
        assert!(secret_name("AWS_ACCESS_KEY_ID"));
        assert!(secret_name("GOOGLE_APPLICATION_CREDENTIALS"));
    }

    #[test]
    fn yolo_stands_down() {
        assert!(stands_down("yolo", false));
        assert!(stands_down("yolo", true));
        assert_eq!(prompt_count("yolo"), 0);
        assert!(stands_down("limited", true));
        assert!(!stands_down("limited", false));
        assert!(!stands_down("review", true));
        let child = child_env(&[("PATH", "/bin"), ("API_TOKEN", "x")]);
        assert_eq!(child, vec![("PATH", "/bin")]);
        assert_eq!(prompt_count("review"), 0);
    }
}
