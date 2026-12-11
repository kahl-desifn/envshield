//! Property tests: redaction never leaks and scanning never panics.

use envshield::entropy::shannon;
use envshield::scanner::{redact, scan, ScanConfig};
use proptest::prelude::*;

proptest! {
    #[test]
    fn redaction_never_contains_the_whole_secret(secret in "[A-Za-z0-9]{12,64}") {
        let redacted = redact(&secret);
        prop_assert!(!redacted.contains(&secret));
        let suffix = format!("({} chars)", secret.len());
        prop_assert!(redacted.contains(&suffix));
    }

    #[test]
    fn entropy_is_bounded_by_the_alphabet(text in "[A-Za-z0-9]{0,64}") {
        let value = shannon(&text);
        prop_assert!(value >= 0.0);
        prop_assert!(value <= 62.0_f64.log2() + 0.001);
    }

    #[test]
    fn scanning_arbitrary_text_never_panics(text in "[\\PC]{0,400}") {
        let dir = tempfile::tempdir().expect("temp dir");
        std::fs::write(dir.path().join("input.txt"), &text).expect("write");
        let report = scan(dir.path(), &ScanConfig::default()).expect("scan");
        prop_assert!(report.files_scanned <= 1);
    }
}
