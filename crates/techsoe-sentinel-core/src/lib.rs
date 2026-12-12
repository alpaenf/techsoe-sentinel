//! Core domain models, configuration management, branding, and project discovery
//! for TechSoe Sentinel.

pub mod branding;
pub mod config;
pub mod discovery;
pub mod error;
pub mod model;
pub mod report;

pub use config::{
    ProjectConfig, RemediationConfig, ReportingConfig, RulesConfig, ScanConfig, ScannerToggle,
    ScannersConfig, SentinelConfig, DEFAULT_CONFIG_FILENAME,
};
pub use discovery::{discover_project, DiscoveredFile, DiscoveryOptions, ProjectDiscoveryReport};
pub use error::{Result, SentinelError};
pub use model::{
    Confidence, FileLocation, Finding, Language, RemediationMode, RuleCategory,
    ScannerExecutionStatus, Severity, StandardsReference, VerificationStatus,
};
pub use report::{
    ReportMetadata, ScanOutcome, ScannerRunSummary, SecurityReport, SeverityDistribution,
    LATEST_REPORT_FILENAME,
};
