//! Twin for the child environment filter.
//!
//! The model include stays. The real wrapper and the real permission check
//! are included too, and the tests call them. YOLO stands down. The filter
//! removes a secret-shaped name from the child and leaves an ordinary name.
#![allow(dead_code)]

include!("tool_session.rs");

#[path = "../core/shell_env_model.rs"]
mod shell_env_model;

#[path = "../core/shell_env.rs"]
mod shell_env;

#[path = "../core/permissions.rs"]
mod permissions;

#[test]
fn yolo_stands_down() {
    assert!(shell_env_model::stands_down("yolo", false));
    assert!(shell_env_model::stands_down("yolo", true));
    assert_eq!(shell_env_model::prompt_count("yolo"), 0);
    assert!(shell_env_model::stands_down("limited", true));
    assert!(!shell_env_model::stands_down("limited", false));
    assert!(!shell_env_model::stands_down("review", true));
    let call = tool_call("shell_env");
    assert!(permissions::stands_down(&yolo_session(), &call));
    assert!(!permissions::stands_down(&review_session(), &call));
}

#[test]
fn strip_child_removes_a_secret_shaped_var_and_keeps_an_ordinary_var() {
    let ordinary = "TWIN_PLAIN_NAME";
    let secret = "TWIN_SERVICE_TOKEN";
    let ordinary_value = "kept-plain";
    let secret_value = "hidden-token";
    let _restore = RestoreEnv { keys: [ordinary, secret] };
    // SAFETY: this test owns these two names and removes them when it returns.
    // Run the twin with one test thread so no other thread reads the environment.
    unsafe {
        std::env::set_var(ordinary, ordinary_value);
        std::env::set_var(secret, secret_value);
    }
    assert_eq!(std::env::var(ordinary).as_deref(), Ok(ordinary_value));
    assert_eq!(std::env::var(secret).as_deref(), Ok(secret_value));
    assert!(shell_env_model::secret_name(secret));
    assert!(!shell_env_model::secret_name(ordinary));

    let mut command = std::process::Command::new("/bin/sh");
    command.arg("-c").arg(format!(
        "printf '%s\\n' \"${{{ordinary}-MISSING}}\"; printf '%s\\n' \"${{{secret}-ABSENT}}\""
    ));
    shell_env::strip_child(&mut command);
    let removed_secret = command.get_envs().any(|(key, value)| key.to_str() == Some(secret) && value.is_none());
    let kept_ordinary = command.get_envs().all(|(key, _)| key.to_str() != Some(ordinary));
    assert!(removed_secret, "secret-shaped name was not removed from the child");
    assert!(kept_ordinary, "ordinary name was removed from the child");

    let output = command.output().expect("child process");
    assert!(
        output.status.success(),
        "child status {} {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8(output.stdout).expect("child output");
    let mut lines = text.lines();
    assert_eq!(lines.next(), Some(ordinary_value));
    assert_eq!(lines.next(), Some("ABSENT"));
}

struct RestoreEnv {
    keys: [&'static str; 2],
}

impl Drop for RestoreEnv {
    fn drop(&mut self) {
        for key in self.keys {
            // SAFETY: the test set these names and is the only writer.
            unsafe { std::env::remove_var(key) }
        }
    }
}

fn main() {}
