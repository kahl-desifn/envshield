//! End-to-end scanner behaviour on a temporary tree.

use std::fs;

use envshield::scanner::{scan, ScanConfig};

fn write(dir: &std::path::Path, name: &str, body: &str) {
    let path = dir.join(name);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("mkdir");
    }
    fs::write(path, body).expect("write fixture");
}

#[test]
fn finds_planted_secrets_across_file_types() {
    let dir = tempfile::tempdir().expect("temp dir");
    write(
        dir.path(),
        "app/settings.py",
        &format!("AWS_KEY = '{}'\n", concat!("AKIA", "IOSFODNN7REALKEY")), // envshield:allow
    );
    write(
        dir.path(),
        "deploy/secret.yaml",
        &format!(
            "github: {}\n",
            concat!("ghp_", "0123456789abcdefghijklmnopqrstuvwxyz")
        ), // envshield:allow
    );
    write(
        dir.path(),
        "db.env",
        "DATABASE_URL=postgres://app:s3cr3tpass@db.internal:5432/app\n", // envshield:allow
    );
    let report = scan(dir.path(), &ScanConfig::default()).expect("scan");
    let rules: Vec<&str> = report.findings.iter().map(|f| f.rule).collect();
    assert!(rules.contains(&"aws-access-key-id"));
    assert!(rules.contains(&"github-token"));
    assert!(rules.contains(&"connection-string-password"));
}

#[test]
fn clean_tree_produces_no_findings() {
    let dir = tempfile::tempdir().expect("temp dir");
    write(
        dir.path(),
        "src/main.rs",
        "fn main() { println!(\"hello\"); }\n",
    );
    write(
        dir.path(),
        "README.md",
        "# project\n\nNothing secret here.\n",
    );
    let report = scan(dir.path(), &ScanConfig::default()).expect("scan");
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn ignore_file_and_rule_switch_work() {
    let dir = tempfile::tempdir().expect("temp dir");
    write(
        dir.path(),
        ".envshieldignore",
        "fixtures/\nrule:jwt\nrule:high-entropy-string\n",
    );
    write(dir.path(), "fixtures/keys.txt", "AKIAIOSFODNN7REALKEY\n"); // envshield:allow
    write(
        dir.path(),
        "src/token.js",
        "const t = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmnop';\n", // envshield:allow
    );
    let report = scan(dir.path(), &ScanConfig::default()).expect("scan");
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn entropy_rule_can_be_disabled() {
    let dir = tempfile::tempdir().expect("temp dir");
    write(
        dir.path(),
        "gen.txt",
        &format!(
            "const k = \"{}\";\n",
            concat!("Zx9Qm2Lp7Rt4Vb8Nc3Kd6Wf1", "Hy5Jg0") // envshield:allow
        ), // envshield:allow
    );
    let with_entropy = scan(dir.path(), &ScanConfig::default()).expect("scan");
    assert_eq!(with_entropy.findings.len(), 1);
    let config = ScanConfig {
        entropy_enabled: false,
        ..ScanConfig::default()
    };
    let without = scan(dir.path(), &config).expect("scan");
    assert!(without.findings.is_empty());
}
