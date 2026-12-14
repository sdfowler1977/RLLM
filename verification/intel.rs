//! Verification twin for the threat-indicator store.
//! normalize_cve reads a lookup object or text. A stored indicator is the CVE id only.
#![allow(dead_code)]

#[path = "../core/intel_model.rs"]
mod intel_model;

fn main() {}

#[test]
fn twin_normalize_cve_keeps_the_id_and_drops_a_credential_query() {
    let record = intel_model::normalize_cve_document(
        r#"{"id":"CVE-2024-12345","severity":"high","password":"super-secret-token","references":[{"url":"https://example.test/advisory?api_key=super-secret-token"}]}"#,
    )
    .unwrap();
    assert_eq!(record.id, "CVE-2024-12345");
    assert_eq!(record.severity, "high");
    assert_eq!(record.refs, vec!["https://example.test/advisory".to_string()]);
    let dumped = format!("{record:?}");
    assert!(!dumped.to_ascii_lowercase().contains("super-secret"));
    assert!(!dumped.contains("api_key"));
    assert!(!dumped.to_ascii_lowercase().contains("password"));
}
