//! Orchestration: walk, match, filter, report.

use std::path::{Path, PathBuf};

use crate::allowlist::Allowlist;
use crate::error::Result;
use crate::report::{Finding, ScanReport};
use crate::rules::{RuleSet, Severity};
use crate::walker;

/// How the scan is configured.
#[derive(Debug, Clone)]
pub struct ScanConfig {
    /// Minimum length of a token considered for the entropy rule.
    pub entropy_min_len: usize,
    /// Minimum entropy in bits per character for the entropy rule.
    pub entropy_threshold: f64,
    /// Run the entropy rule at all.
    pub entropy_enabled: bool,
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            entropy_min_len: 20,
            entropy_threshold: 4.5,
            entropy_enabled: true,
        }
    }
}

/// Scan `root` and return every finding that survived the allowlist.
pub fn scan(root: &Path, config: &ScanConfig) -> Result<ScanReport> {
    let allowlist = Allowlist::load(root)?;
    let rules = RuleSet::builtin()?;
    let files = walker::collect(root, &allowlist)?;
    let mut report = ScanReport {
        files_scanned: files.len(),
        ..ScanReport::default()
    };
    for path in files {
        let Some(text) = walker::read_text(&path)? else {
            continue;
        };
        let relative = path.strip_prefix(root).unwrap_or(&path).to_path_buf();
        scan_text(&rules, &allowlist, config, &relative, &text, &mut report);
    }
    Ok(report)
}

fn scan_text(
    rules: &RuleSet,
    allowlist: &Allowlist,
    config: &ScanConfig,
    relative: &Path,
    text: &str,
    report: &mut ScanReport,
) {
    for (index, line) in text.lines().enumerate() {
        if Allowlist::line_allows(line) {
            report.suppressed += 1;
            continue;
        }
        let mut matches = rules.scan_line(line);
        if config.entropy_enabled {
            // An entropy hit inside a value a format rule already caught is the
            // same secret twice, so keep only the more specific rule.
            let entropy =
                rules.scan_entropy(line, config.entropy_min_len, config.entropy_threshold);
            for candidate in entropy {
                let overlaps = matches
                    .iter()
                    .any(|known| candidate.start < known.end && known.start < candidate.end);
                if !overlaps {
                    matches.push(candidate);
                }
            }
        }
        for found in matches {
            if allowlist.ignores_rule(found.rule) {
                report.suppressed += 1;
                continue;
            }
            if Allowlist::is_placeholder(&found.secret) {
                report.suppressed += 1;
                continue;
            }
            report.findings.push(Finding {
                rule: found.rule,
                severity: found.severity,
                path: relative.to_path_buf(),
                line: index + 1,
                column: found.start + 1,
                redacted: redact(&found.secret),
                entropy: (found.entropy * 100.0).round() / 100.0,
            });
        }
    }
}

/// Show enough of a secret to recognise it, never enough to use it.
pub fn redact(secret: &str) -> String {
    let chars: Vec<char> = secret.chars().collect();
    let keep = if chars.len() >= 12 { 4 } else { 2 };
    let prefix: String = chars.iter().take(keep).collect();
    format!("{prefix}...({} chars)", chars.len())
}

/// Convenience wrapper that scans a single file for tests.
pub fn scan_file(path: &Path, config: &ScanConfig) -> Result<Vec<Finding>> {
    let rules = RuleSet::builtin()?;
    let allowlist = Allowlist::default();
    let mut report = ScanReport::default();
    if let Some(text) = walker::read_text(path)? {
        let name = PathBuf::from(path.file_name().unwrap_or_default());
        scan_text(&rules, &allowlist, config, &name, &text, &mut report);
    }
    Ok(report.findings)
}

/// Highest severity present in a report.
pub fn highest_severity(report: &ScanReport) -> Option<Severity> {
    report.findings.iter().map(|finding| finding.severity).max()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redaction_keeps_a_prefix_and_the_length() {
        let redacted = redact(concat!("AKIA", "IOSFODNN7REALKEY")); // envshield:allow
        assert!(redacted.starts_with("AKIA"));
        assert!(redacted.contains("(20 chars)"));
        assert!(!redacted.contains("REALKEY"));
    }

    #[test]
    fn scan_finds_a_planted_secret_and_skips_placeholders() {
        let dir = tempfile::tempdir().expect("temp dir");
        std::fs::write(
            dir.path().join("config.py"),
            format!(
                "aws = '{}'\nplaceholder = '{}'\n",
                concat!("AKIA", "IOSFODNN7REALKEY"),
                concat!("AKIA", "IOSFODNN7EXAMPLE")
            ), // envshield:allow
        )
        .expect("write");
        let report = scan(dir.path(), &ScanConfig::default()).expect("scan");
        assert_eq!(report.findings.len(), 1);
        assert_eq!(report.findings[0].rule, "aws-access-key-id");
        assert_eq!(report.findings[0].line, 1);
        assert_eq!(report.suppressed, 1);
    }

    #[test]
    fn inline_annotation_suppresses_the_line() {
        let dir = tempfile::tempdir().expect("temp dir");
        std::fs::write(
            dir.path().join("x.txt"),
            format!(
                "key={} // envshield:allow\n",
                concat!("AKIA", "IOSFODNN7REALKEY")
            ),
        )
        .expect("write");
        let report = scan(dir.path(), &ScanConfig::default()).expect("scan");
        assert!(report.findings.is_empty());
        assert_eq!(report.suppressed, 1);
    }
}
