//! Findings and their rendering.

use std::path::PathBuf;

use serde::Serialize;

use crate::rules::Severity;

/// One leaked-looking value.
#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    /// Rule that matched.
    pub rule: &'static str,
    /// Severity of the rule.
    pub severity: Severity,
    /// File path relative to the scanned root.
    pub path: PathBuf,
    /// One-based line number.
    pub line: usize,
    /// One-based column of the match.
    pub column: usize,
    /// Redacted preview of the secret.
    pub redacted: String,
    /// Entropy of the matched text in bits per character.
    pub entropy: f64,
}

/// Everything a scan produced.
#[derive(Debug, Clone, Default, Serialize)]
pub struct ScanReport {
    /// Files that were read.
    pub files_scanned: usize,
    /// Findings that survived the allowlist.
    pub findings: Vec<Finding>,
    /// Matches suppressed by a placeholder, ignore entry or inline annotation.
    pub suppressed: usize,
}

impl ScanReport {
    /// Human-readable rendering, one line per finding.
    pub fn text(&self) -> String {
        let mut out = String::new();
        for finding in &self.findings {
            out.push_str(&format!(
                "{:<5} {:<28} {}:{}:{}  {}\n",
                match finding.severity {
                    Severity::High => "HIGH",
                    Severity::Low => "LOW",
                },
                finding.rule,
                finding.path.display(),
                finding.line,
                finding.column,
                finding.redacted
            ));
        }
        out.push_str(&format!(
            "scanned {} files: {} findings, {} suppressed\n",
            self.files_scanned,
            self.findings.len(),
            self.suppressed
        ));
        out
    }

    /// Number of findings at or above `severity`.
    pub fn count_at_least(&self, severity: Severity) -> usize {
        self.findings
            .iter()
            .filter(|finding| finding.severity >= severity)
            .count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_only_findings_at_or_above_a_severity() {
        let mut report = ScanReport::default();
        report.findings.push(Finding {
            rule: "jwt",
            severity: Severity::Low,
            path: PathBuf::from("a.txt"),
            line: 1,
            column: 1,
            redacted: "eyJ...".to_string(),
            entropy: 4.0,
        });
        assert_eq!(report.count_at_least(Severity::Low), 1);
        assert_eq!(report.count_at_least(Severity::High), 0);
    }
}
