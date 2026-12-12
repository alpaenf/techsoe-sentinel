use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use globset::{Glob, GlobSet, GlobSetBuilder};
use ignore::WalkBuilder;
use serde::{Deserialize, Serialize};

use crate::config::default_excludes;
use crate::error::{Result, SentinelError};
use crate::model::Language;

/// Options controlling project file discovery.
#[derive(Debug, Clone)]
pub struct DiscoveryOptions {
    pub exclude_patterns: Vec<String>,
    pub language_filter: Option<Language>,
    pub respect_gitignore: bool,
    pub max_file_size_bytes: u64,
}

impl Default for DiscoveryOptions {
    fn default() -> Self {
        Self {
            exclude_patterns: default_excludes(),
            language_filter: None,
            respect_gitignore: true,
            max_file_size_bytes: 2 * 1024 * 1024,
        }
    }
}

/// Metadata for a single discovered source file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredFile {
    pub path: PathBuf,
    pub relative_path: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub language: Option<Language>,
    pub size_bytes: u64,
}

/// Summary of files and programming languages discovered inside a target directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectDiscoveryReport {
    pub root: PathBuf,
    pub total_files_discovered: usize,
    pub skipped_files: usize,
    pub language_counts: BTreeMap<Language, usize>,
    pub detected_languages: Vec<Language>,
    pub files: Vec<DiscoveredFile>,
}

/// Walks `root` and identifies source files and programming languages while respecting
/// `.gitignore` rules, exclude globs, language filters, and file-size bounds.
pub fn discover_project(root: &Path, options: &DiscoveryOptions) -> Result<ProjectDiscoveryReport> {
    if !root.exists() {
        return Err(SentinelError::InvalidProjectPath(root.to_path_buf()));
    }

    let exclude_set = build_glob_set(&options.exclude_patterns)?;
    let mut files = Vec::new();
    let mut language_counts: BTreeMap<Language, usize> = BTreeMap::new();
    let mut detected_set: BTreeSet<Language> = BTreeSet::new();
    let mut skipped_files: usize = 0;

    let mut walker = WalkBuilder::new(root);
    walker
        .hidden(false)
        .git_ignore(options.respect_gitignore)
        .git_global(options.respect_gitignore)
        .git_exclude(options.respect_gitignore)
        .parents(options.respect_gitignore);

    for entry in walker.build() {
        let entry = match entry {
            Ok(e) => e,
            Err(_) => {
                skipped_files += 1;
                continue;
            }
        };

        let path = entry.path();
        if path.is_dir() {
            continue;
        }

        let relative_path = path.strip_prefix(root).unwrap_or(path).to_path_buf();

        // Always skip .git internals even when hidden(false) is set.
        if is_inside_git_dir(&relative_path) || is_excluded(&exclude_set, &relative_path) {
            skipped_files += 1;
            continue;
        }

        let metadata = match entry.metadata() {
            Ok(m) => m,
            Err(_) => {
                skipped_files += 1;
                continue;
            }
        };

        let size_bytes = metadata.len();
        if size_bytes > options.max_file_size_bytes {
            skipped_files += 1;
            continue;
        }

        let language = Language::from_path(path);

        if let Some(required_lang) = options.language_filter {
            if language != Some(required_lang) {
                continue;
            }
        }

        if let Some(lang) = language {
            *language_counts.entry(lang).or_insert(0) += 1;
            detected_set.insert(lang);
        }

        files.push(DiscoveredFile {
            path: path.to_path_buf(),
            relative_path,
            language,
            size_bytes,
        });
    }

    files.sort_by(|a, b| a.relative_path.cmp(&b.relative_path));

    Ok(ProjectDiscoveryReport {
        root: root.to_path_buf(),
        total_files_discovered: files.len(),
        skipped_files,
        language_counts,
        detected_languages: detected_set.into_iter().collect(),
        files,
    })
}

fn build_glob_set(patterns: &[String]) -> Result<GlobSet> {
    let mut builder = GlobSetBuilder::new();
    for pattern in patterns {
        let glob = Glob::new(pattern).map_err(|err| SentinelError::InvalidExcludePattern {
            pattern: pattern.clone(),
            message: err.to_string(),
        })?;
        builder.add(glob);
    }
    builder
        .build()
        .map_err(|err| SentinelError::InvalidExcludePattern {
            pattern: patterns.join(", "),
            message: err.to_string(),
        })
}

fn is_inside_git_dir(relative_path: &Path) -> bool {
    relative_path.components().any(|c| c.as_os_str() == ".git")
}

fn is_excluded(glob_set: &GlobSet, relative_path: &Path) -> bool {
    // Normalize Windows backslashes so POSIX-style exclude globs match portably.
    let normalized = relative_path.to_string_lossy().replace('\\', "/");
    glob_set.is_match(normalized.as_str())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn discovers_supported_languages_and_excludes_vendor_dirs() {
        let dir = tempdir().unwrap();
        fs::create_dir_all(dir.path().join("src")).unwrap();
        fs::create_dir_all(dir.path().join("node_modules/pkg")).unwrap();
        fs::create_dir_all(dir.path().join("vendor/lib")).unwrap();

        fs::write(dir.path().join("src/index.php"), "<?php echo 'hi';").unwrap();
        fs::write(dir.path().join("src/app.ts"), "export const x = 1;").unwrap();
        fs::write(dir.path().join("src/helper.py"), "print('ok')").unwrap();
        fs::write(
            dir.path().join("node_modules/pkg/index.js"),
            "module.exports = {};",
        )
        .unwrap();
        fs::write(dir.path().join("vendor/lib/bad.php"), "<?php // excluded").unwrap();

        let report = discover_project(dir.path(), &DiscoveryOptions::default()).unwrap();
        assert_eq!(report.total_files_discovered, 3);
        assert_eq!(report.language_counts.get(&Language::Php), Some(&1));
        assert_eq!(report.language_counts.get(&Language::TypeScript), Some(&1));
        assert_eq!(report.language_counts.get(&Language::Python), Some(&1));
        assert_eq!(report.language_counts.get(&Language::JavaScript), None);
    }

    #[test]
    fn filters_by_specific_language() {
        let dir = tempdir().unwrap();
        fs::write(dir.path().join("index.php"), "<?php echo 1;").unwrap();
        fs::write(dir.path().join("script.py"), "print(1)").unwrap();

        let opts = DiscoveryOptions {
            language_filter: Some(Language::Php),
            ..Default::default()
        };

        let report = discover_project(dir.path(), &opts).unwrap();
        assert_eq!(report.total_files_discovered, 1);
        assert_eq!(report.detected_languages, vec![Language::Php]);
    }

    #[test]
    fn skips_files_above_max_size() {
        let dir = tempdir().unwrap();
        fs::write(dir.path().join("small.py"), "x = 1").unwrap();
        fs::write(dir.path().join("big.py"), "a".repeat(2048)).unwrap();

        let opts = DiscoveryOptions {
            max_file_size_bytes: 512,
            ..Default::default()
        };

        let report = discover_project(dir.path(), &opts).unwrap();
        assert_eq!(report.total_files_discovered, 1);
        assert!(report.skipped_files >= 1);
    }

    #[test]
    fn returns_error_for_nonexistent_path() {
        let missing = PathBuf::from("nonexistent-path-sentinel-xyz");
        assert!(matches!(
            discover_project(&missing, &DiscoveryOptions::default()),
            Err(SentinelError::InvalidProjectPath(_))
        ));
    }
}
