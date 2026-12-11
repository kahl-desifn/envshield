//! Secret detection rules: known token formats plus a generic high-entropy rule.

use regex::Regex;

use crate::entropy::{candidate_tokens, looks_random};
use crate::error::{Error, Result};

/// How serious a finding is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// Worth looking at, may be a false positive.
    Low,
    /// Almost certainly a credential.
    High,
}

/// A single detection rule.
pub struct Rule {
    /// Stable identifier used in output and allowlists.
    pub id: &'static str,
    /// Severity when the rule matches.
    pub severity: Severity,
    /// Compiled pattern.
    pattern: Regex,
}

/// A match before allowlist filtering.
#[derive(Debug, Clone)]
pub struct RawMatch {
    /// Rule identifier.
    pub rule: &'static str,
    /// Severity of the rule.
    pub severity: Severity,
    /// Byte offset of the match start within the line.
    pub start: usize,
    /// Byte offset of the match end within the line.
    pub end: usize,
    /// The matched secret text.
    pub secret: String,
    /// Entropy of the secret in bits per character.
    pub entropy: f64,
}

const PATTERNS: [(&str, Severity, &str); 12] = [
    (
        "aws-access-key-id",
        Severity::High,
        r"\b(?:AKIA|ASIA|A3T[A-Z0-9])[A-Z0-9]{16}\b",
    ),
    (
        "aws-secret-access-key",
        Severity::High,
        r#"(?i)aws_?secret_?access_?key\s*[=:]\s*['"]?([A-Za-z0-9/+=]{40})"#,
    ),
    (
        "github-token",
        Severity::High,
        r"\bgh[pousr]_[A-Za-z0-9]{36,}\b",
    ),
    (
        "github-fine-grained-token",
        Severity::High,
        r"\bgithub_pat_[A-Za-z0-9_]{60,}\b",
    ),
    (
        "slack-token",
        Severity::High,
        r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b",
    ),
    (
        "stripe-key",
        Severity::High,
        r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b",
    ),
    (
        "google-api-key",
        Severity::High,
        r"\bAIza[0-9A-Za-z_-]{35}\b",
    ),
    (
        "private-key-block",
        Severity::High,
        r"-----BEGIN (?:RSA |EC |OPENSSH |PGP |DSA )?PRIVATE KEY-----",
    ),
    (
        "jwt",
        Severity::Low,
        r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b",
    ),
    (
        "sendgrid-key",
        Severity::High,
        r"\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b",
    ),
    (
        "generic-secret-assignment",
        Severity::Low,
        r#"(?i)(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key)[a-z0-9_]*\s*[=:]\s*['"]([^'"\s]{8,})['"]"#,
    ),
    (
        "connection-string-password",
        Severity::High,
        r"(?i)(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis|amqp)://[^:/\s]+:([^@\s]{6,})@",
    ),
];

/// Rules compiled once and reused for every line.
pub struct RuleSet {
    rules: Vec<Rule>,
}

impl RuleSet {
    /// Compile the built-in rules.
    pub fn builtin() -> Result<Self> {
        let mut rules = Vec::with_capacity(PATTERNS.len());
        for (id, severity, pattern) in PATTERNS {
            let compiled = Regex::new(pattern).map_err(|err| Error::Rule {
                rule: id.to_string(),
                detail: err.to_string(),
            })?;
            rules.push(Rule {
                id,
                severity,
                pattern: compiled,
            });
        }
        Ok(Self { rules })
    }

    /// All rule identifiers, in evaluation order.
    pub fn ids(&self) -> Vec<&'static str> {
        self.rules.iter().map(|rule| rule.id).collect()
    }

    /// Run every rule over one line and return unfiltered matches.
    pub fn scan_line(&self, line: &str) -> Vec<RawMatch> {
        let mut found = Vec::new();
        for rule in &self.rules {
            for captures in rule.pattern.captures_iter(line) {
                let (start, end, secret) = match captures.get(1) {
                    Some(group) => (group.start(), group.end(), group.as_str().to_string()),
                    None => {
                        let whole = captures.get(0).expect("match has a group zero");
                        (whole.start(), whole.end(), whole.as_str().to_string())
                    }
                };
                found.push(RawMatch {
                    rule: rule.id,
                    severity: rule.severity,
                    start,
                    end,
                    entropy: crate::entropy::shannon(&secret),
                    secret,
                });
            }
        }
        found
    }

    /// High-entropy strings that no format rule caught.
    pub fn scan_entropy(&self, line: &str, min_len: usize, threshold: f64) -> Vec<RawMatch> {
        let mut found = Vec::new();
        for token in candidate_tokens(line, min_len) {
            if looks_random(token, min_len, threshold) {
                let start = line.find(token).unwrap_or(0);
                found.push(RawMatch {
                    rule: "high-entropy-string",
                    severity: Severity::Low,
                    start,
                    end: start + token.len(),
                    secret: token.to_string(),
                    entropy: crate::entropy::shannon(token),
                });
            }
        }
        found
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules() -> RuleSet {
        RuleSet::builtin().expect("builtin rules compile")
    }

    #[test]
    fn detects_aws_access_key() {
        let line = format!("aws_key = \"{}\"", concat!("AKIA", "IOSFODNN7EXAMPLE"));
        let found = rules().scan_line(&line); // envshield:allow
        assert!(found.iter().any(|m| m.rule == "aws-access-key-id"));
    }

    #[test]
    fn detects_github_token() {
        let line = format!(
            "token: {}",
            concat!("ghp_", "0123456789abcdefghijklmnopqrstuvwxyz")
        ); // envshield:allow
        let found = rules().scan_line(&line);
        assert!(found.iter().any(|m| m.rule == "github-token"));
    }

    #[test]
    fn detects_private_key_header() {
        let found = rules().scan_line("-----BEGIN RSA PRIVATE KEY-----"); // envshield:allow
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].severity, Severity::High);
    }

    #[test]
    fn generic_rule_captures_the_value_not_the_key() {
        let found = rules().scan_line("password = \"hunter2hunter2\""); // envshield:allow // envshield:allow
        let generic = found
            .iter()
            .find(|m| m.rule == "generic-secret-assignment")
            .expect("generic rule matches");
        assert_eq!(generic.secret, "hunter2hunter2"); // envshield:allow
    }

    #[test]
    fn connection_string_captures_only_the_password() {
        let found = rules().scan_line("postgres://app:s3cr3tpass@db.internal:5432/app"); // envshield:allow
        let match_ = found
            .iter()
            .find(|m| m.rule == "connection-string-password")
            .expect("connection string rule matches");
        assert_eq!(match_.secret, "s3cr3tpass"); // envshield:allow
    }

    #[test]
    fn entropy_rule_catches_unlabelled_tokens() {
        let line = format!(
            "const k = \"{}\";",
            concat!("Zx9Qm2Lp7Rt4Vb8Nc3Kd6Wf1", "Hy5Jg0") // envshield:allow
        ); // envshield:allow
        let found = rules().scan_entropy(&line, 20, 4.0); // envshield:allow
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].rule, "high-entropy-string");
    }
}
