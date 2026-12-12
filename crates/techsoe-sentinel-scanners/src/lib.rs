//! Scanner adapters (Semgrep, Gitleaks, and future Trivy/ZAP), orchestrator,
//! and finding normalization for TechSoe Sentinel.

pub mod adapter;
pub mod error;
pub mod gitleaks;
pub mod normalize;
pub mod semgrep;
pub mod trivy;

pub use adapter::{ScannerAdapter, ScannerContext, ScannerOrchestrator, ScannerOutput};
pub use error::{Result, ScannerError};
pub use gitleaks::{parse_gitleaks_json, GitleaksAdapter};
pub use normalize::{
    compute_fingerprint, enrich_finding_with_rule, extract_tss_rule_id, normalize_relative_path,
    redact_line_with_secret, redact_secret,
};
pub use semgrep::{parse_semgrep_json, SemgrepAdapter};
pub use trivy::{parse_trivy_json, TrivyAdapter};
