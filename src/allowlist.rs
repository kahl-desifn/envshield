//! Allowlists: placeholders, ignore files and inline annotations.

use std::path::{Path, PathBuf};

use crate::error::{io, Result};

/// Substrings that mark a value as a documented placeholder rather than a leak.
const PLACEHOLDER_MARKERS: [&str; 14] = [
    "example",
    "sample",
    "dummy",
    "placeholder",
    "redacted",
    "changeme",
    "your_",
    "your-",
    "xxxx",
    "0000",
    "1234567890",
    "fake",
    "not-a-real",
    "test-only",
];

/// Inline annotation that suppresses a finding on the same line.
pub const INLINE_ALLOW: &str = "envshield:allow";

/// Everything the scanner suppresses before reporting.
#[derive(Debug, Clone, Default)]
pub struct Allowlist {
    ignored_files: Vec<String>,
    ignored_rules: Vec<String>,
}

impl Allowlist {
    /// Load `.envshieldignore` from `root` when it exists.
    ///
    /// Each line is either a path fragment (`vendor/`), a file name
    /// (`*.lock`) or a rule identifier prefixed with `rule:`.
    pub fn load(root: &Path) -> Result<Self> {
        let path = root.join(".envshieldignore");
        let text = match std::fs::read_to_string(&path) {
            Ok(text) => text,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(err) => return Err(io(&path, err)),
        };
        Ok(Self::from_text(&text))
    }

    /// Build an allowlist from ignore-file contents.
    pub fn from_text(text: &str) -> Self {
        let mut list = Self::default();
        for line in text.lines() {
            let entry = line.trim();
            if entry.is_empty() || entry.starts_with('#') {
                continue;
            }
            match entry.strip_prefix("rule:") {
                Some(rule) => list.ignored_rules.push(rule.trim().to_string()),
                None => list.ignored_files.push(entry.to_string()),
            }
        }
        list
    }

    /// Whether a path is excluded from scanning entirely.
    pub fn ignores_path(&self, relative: &Path) -> bool {
        let display = relative.to_string_lossy().replace('\\', "/");
        self.ignored_files.iter().any(|entry| {
            if let Some(suffix) = entry.strip_prefix('*') {
                display.ends_with(suffix)
            } else {
                display.contains(entry.as_str())
            }
        })
    }

    /// Whether a rule is switched off.
    pub fn ignores_rule(&self, rule: &str) -> bool {
        self.ignored_rules.iter().any(|entry| entry == rule)
    }

    /// Whether a value is a documented placeholder.
    pub fn is_placeholder(value: &str) -> bool {
        let lowered = value.to_lowercase();
        if PLACEHOLDER_MARKERS
            .iter()
            .any(|marker| lowered.contains(marker))
        {
            return true;
        }
        // A single repeated character is filler, not a credential.
        let mut chars = value.chars();
        match chars.next() {
            Some(first) => value.chars().all(|c| c == first),
            None => true,
        }
    }

    /// Whether a line carries an inline allow annotation.
    pub fn line_allows(line: &str) -> bool {
        line.contains(INLINE_ALLOW)
    }
}

/// Default directories and files never worth scanning.
pub fn default_skip_dirs() -> Vec<PathBuf> {
    [
        ".git",
        "node_modules",
        "target",
        "dist",
        "build",
        "vendor",
        ".venv",
        "venv",
        "__pycache__",
        ".next",
        ".cargo",
    ]
    .iter()
    .map(PathBuf::from)
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn placeholders_are_recognised() {
        assert!(Allowlist::is_placeholder(concat!(
            "AKIA",
            "IOSFODNN7EXAMPLE"
        )));
        assert!(Allowlist::is_placeholder("your_token_here"));
        assert!(Allowlist::is_placeholder("xxxxxxxxxxxx"));
        assert!(!Allowlist::is_placeholder("Zx9Qm2Lp7Rt4Vb8Nc3Kd6Wf1")); // envshield:allow
    }

    #[test]
    fn ignore_file_supports_paths_globs_and_rules() {
        let list = Allowlist::from_text("vendor/\n*.lock\nrule:jwt\n# comment\n");
        assert!(list.ignores_path(Path::new("vendor/lib/keys.txt")));
        assert!(list.ignores_path(Path::new("Cargo.lock")));
        assert!(list.ignores_rule("jwt"));
        assert!(!list.ignores_path(Path::new("src/main.rs")));
    }

    #[test]
    fn inline_annotation_suppresses_a_line() {
        assert!(Allowlist::line_allows("let k = \"x\"; // envshield:allow"));
        assert!(!Allowlist::line_allows("let k = \"x\";"));
    }
}
