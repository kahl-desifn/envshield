//! File discovery: text files under a root, skipping binaries and vendor trees.

use std::fs;
use std::path::{Path, PathBuf};

use crate::allowlist::{default_skip_dirs, Allowlist};
use crate::error::{io, Result};

/// Largest file worth scanning; bigger files are almost always data blobs.
pub const MAX_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// Lockfiles are full of integrity hashes that look exactly like secrets.
const SKIP_FILE_NAMES: [&str; 10] = [
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "Cargo.lock",
    "poetry.lock",
    "uv.lock",
    "go.sum",
    "composer.lock",
    "Gemfile.lock",
    "npm-shrinkwrap.json",
];

/// Minified bundles and source maps: generated blobs, not hand-written code.
const SKIP_FILE_SUFFIXES: [&str; 4] = [".min.js", ".min.css", ".map", ".bundle.js"];

fn skip_file(name: &str) -> bool {
    SKIP_FILE_NAMES.contains(&name)
        || SKIP_FILE_SUFFIXES
            .iter()
            .any(|suffix| name.ends_with(suffix))
}

/// Collect scannable files under `root`.
pub fn collect(root: &Path, allowlist: &Allowlist) -> Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    let skip = default_skip_dirs();
    walk(root, root, &skip, allowlist, &mut files)?;
    files.sort();
    Ok(files)
}

fn walk(
    root: &Path,
    dir: &Path,
    skip: &[PathBuf],
    allowlist: &Allowlist,
    out: &mut Vec<PathBuf>,
) -> Result<()> {
    let entries = fs::read_dir(dir).map_err(|err| io(dir, err))?;
    for entry in entries {
        let entry = entry.map_err(|err| io(dir, err))?;
        let path = entry.path();
        let file_type = entry.file_type().map_err(|err| io(&path, err))?;
        if file_type.is_dir() {
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default();
            if skip.iter().any(|skipped| skipped.as_os_str() == name) {
                continue;
            }
            walk(root, &path, skip, allowlist, out)?;
        } else if file_type.is_file() {
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default();
            if skip_file(name) {
                continue;
            }
            let relative = path.strip_prefix(root).unwrap_or(&path);
            if allowlist.ignores_path(relative) {
                continue;
            }
            let size = entry.metadata().map(|m| m.len()).unwrap_or_default();
            if size == 0 || size > MAX_FILE_BYTES {
                continue;
            }
            out.push(path);
        }
    }
    Ok(())
}

/// Read a file as UTF-8 text, or `None` when it is binary.
pub fn read_text(path: &Path) -> Result<Option<String>> {
    let bytes = fs::read(path).map_err(|err| io(path, err))?;
    if bytes.iter().take(8000).any(|byte| *byte == 0) {
        return Ok(None);
    }
    Ok(String::from_utf8(bytes).ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn skips_lockfiles_and_minified_bundles() {
        let dir = tempfile::tempdir().expect("temp dir");
        fs::write(dir.path().join("package-lock.json"), "{}").expect("write");
        fs::write(dir.path().join("app.min.js"), "var a=1;").expect("write");
        fs::write(dir.path().join("keep.js"), "var a = 1;").expect("write");
        let files = collect(dir.path(), &Allowlist::default()).expect("collect");
        let names: Vec<String> = files
            .iter()
            .map(|p| {
                p.file_name()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .to_string()
            })
            .collect();
        assert_eq!(names, ["keep.js"]);
    }

    #[test]
    fn skips_vendor_trees_and_binaries() {
        let dir = tempfile::tempdir().expect("temp dir");
        fs::write(dir.path().join("keep.txt"), "hello").expect("write");
        fs::create_dir_all(dir.path().join("node_modules/pkg")).expect("mkdir");
        fs::write(dir.path().join("node_modules/pkg/index.js"), "x").expect("write");
        fs::write(dir.path().join("blob.bin"), [0u8, 1, 2, 3]).expect("write");
        let files = collect(dir.path(), &Allowlist::default()).expect("collect");
        let names: Vec<String> = files
            .iter()
            .map(|p| {
                p.file_name()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .to_string()
            })
            .collect();
        assert_eq!(names, ["blob.bin", "keep.txt"]);
        assert!(read_text(&dir.path().join("blob.bin"))
            .expect("read")
            .is_none());
    }
}
