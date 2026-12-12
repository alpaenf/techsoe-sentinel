use std::fs;
use std::path::Path;

use techsoe_sentinel_core::SecurityReport;

use crate::error::{ReportError, Result};

/// Renders a `SecurityReport` as pretty-printed JSON.
pub fn render_json(report: &SecurityReport) -> Result<String> {
    Ok(serde_json::to_string_pretty(report)?)
}

/// Writes a `SecurityReport` as pretty-printed JSON to `path`, creating parent directories if needed.
pub fn save_report_json(report: &SecurityReport, path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|source| ReportError::Io {
                path: parent.to_path_buf(),
                source,
            })?;
        }
    }

    let json = render_json(report)?;
    fs::write(path, json).map_err(|source| ReportError::Io {
        path: path.to_path_buf(),
        source,
    })?;

    Ok(())
}

/// Loads a previously saved JSON `SecurityReport` from disk.
pub fn load_report_json(path: &Path) -> Result<SecurityReport> {
    if !path.exists() {
        return Err(ReportError::NotFound(path.to_path_buf()));
    }

    let raw = fs::read_to_string(path).map_err(|source| ReportError::Io {
        path: path.to_path_buf(),
        source,
    })?;

    Ok(serde_json::from_str(&raw)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use techsoe_sentinel_core::{
        Language, ReportMetadata, ScannerExecutionStatus, ScannerRunSummary,
    };
    use tempfile::tempdir;

    #[test]
    fn saves_and_loads_json_report_roundtrip() {
        let dir = tempdir().unwrap();
        let report_path = dir.path().join("reports/latest-scan.json");

        let meta = ReportMetadata::new(
            "demo",
            PathBuf::from("."),
            "0.1.0",
            "0.1.0",
            4,
            vec![Language::Php, Language::Python],
        );
        let scanners = vec![ScannerRunSummary {
            scanner: "semgrep".to_string(),
            status: ScannerExecutionStatus::Success,
            version: Some("1.90.0".to_string()),
            findings_count: 0,
            duration_ms: 42,
            message: None,
        }];
        let report = SecurityReport::build(meta, scanners, Vec::new());

        save_report_json(&report, &report_path).unwrap();
        let loaded = load_report_json(&report_path).unwrap();
        assert_eq!(loaded, report);
    }
}
