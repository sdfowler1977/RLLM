//! Named slots keep sealed bytes. A public view has the name and whether
//! the slot is set. It never carries the secret or the sealed bytes.

pub const MAX_SLOTS: usize = 32;
pub const MAX_NAME: usize = 64;
pub const MAX_SECRET: usize = 4096;
pub const MAX_SEALED_TEXT: usize = 8192;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Slot {
    pub name: String,
    pub sealed: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Public {
    pub name: String,
    pub set: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyStep {
    Create,
    Read,
}

pub fn accept_name(name: &str) -> Result<(), String> {
    if (1..=MAX_NAME).contains(&name.len())
        && name.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    {
        Ok(())
    } else {
        Err(format!("name must be 1 to {MAX_NAME} letters, digits, hyphens, or underscores"))
    }
}

pub fn accept_secret(secret: &str) -> Result<(), String> {
    if secret.is_empty() || secret.len() > MAX_SECRET {
        Err(format!("secret must be 1 to {MAX_SECRET} bytes"))
    } else {
        Ok(())
    }
}

fn accept_sealed(sealed: &str) -> Result<(), String> {
    if sealed.is_empty() || sealed.len() > MAX_SEALED_TEXT {
        return Err("sealed text is empty or too long".into());
    }
    if sealed.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'=')) {
        Ok(())
    } else {
        Err("sealed text is not encoded".into())
    }
}

pub fn project(slot: &Slot) -> Public {
    Public { name: slot.name.clone(), set: !slot.sealed.is_empty() }
}

pub fn store(slots: &mut Vec<Slot>, name: &str, sealed: &str) -> Result<(), String> {
    accept_name(name)?;
    accept_sealed(sealed)?;
    if let Some(existing) = slots.iter_mut().find(|slot| slot.name == name) {
        existing.sealed = sealed.to_string();
        return Ok(());
    }
    if slots.len() >= MAX_SLOTS {
        return Err("sealed slots are full".into());
    }
    slots.push(Slot { name: name.to_string(), sealed: sealed.to_string() });
    Ok(())
}

pub fn key_step(
    root_is_dir: bool,
    root_is_link: bool,
    key_present: bool,
    key_is_link: bool,
    key_is_file: bool,
    key_len: Option<usize>,
) -> Result<KeyStep, String> {
    if root_is_link {
        return Err("workspace path must not be a link".into());
    }
    if !root_is_dir {
        return Err("workspace path must be a directory".into());
    }
    if !key_present {
        return Ok(KeyStep::Create);
    }
    if key_is_link || !key_is_file {
        return Err("slot key must be a regular file".into());
    }
    if key_len != Some(32) {
        return Err("slot key is the wrong length".into());
    }
    Ok(KeyStep::Read)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_view_omits_secret_and_sealed_bytes() {
        let secret = "feed-token-value";
        let sealed = "QUJDREVGSEALEDTEXT";
        let mut slots = Vec::new();
        store(&mut slots, "intake", sealed).unwrap();
        let shown = slots.iter().map(project).collect::<Vec<_>>();
        let rendered = format!("{shown:?}");
        assert!(!rendered.contains(secret));
        assert!(!rendered.contains(sealed));
        assert_eq!(shown, vec![Public { name: "intake".into(), set: true }]);
        assert!(accept_secret("").is_err());
        assert!(accept_secret(&"x".repeat(MAX_SECRET + 1)).is_err());
        assert!(accept_name("").is_err());
        assert!(accept_name("../slot").is_err());
        store(&mut slots, "intake", "QUJD").unwrap();
        assert_eq!(slots.len(), 1);
        assert_eq!(slots[0].sealed, "QUJD");
        let mut full = Vec::new();
        for index in 0..MAX_SLOTS {
            store(&mut full, &format!("slot-{index}"), "QQ==").unwrap();
        }
        assert!(store(&mut full, "one-more", "QQ==").unwrap_err().contains("full"));
        assert_eq!(key_step(true, false, false, false, false, None), Ok(KeyStep::Create));
        assert_eq!(key_step(true, false, true, false, true, Some(32)), Ok(KeyStep::Read));
        assert!(key_step(true, true, false, false, false, None).unwrap_err().contains("link"));
        assert!(key_step(false, false, false, false, false, None).unwrap_err().contains("directory"));
        assert!(key_step(true, false, true, true, false, None).unwrap_err().contains("regular file"));
        assert!(key_step(true, false, true, false, true, Some(16)).unwrap_err().contains("length"));
    }
}
